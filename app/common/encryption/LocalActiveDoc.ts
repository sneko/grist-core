/**
 * LocalActiveDoc plays, in the browser, the role ActiveDoc plays on the server for regular
 * documents, for encrypted documents: it owns the data engine, applies user actions, and produces
 * the doc actions the rest of the client consumes. What it doesn't do is persist anything:
 * changes are encrypted and pushed to the server (the "relay"), which orders them and forwards
 * them to the other browsers that have the document open.
 *
 * Synchronization is optimistic and linear:
 *  - Each change gets applied to the local engine, encrypted, and pushed as following the latest
 *    change known locally (`head`). The server accepts it only if that's still the latest one.
 *  - If the server refuses it, someone else's change got in first: the local change is undone,
 *    the missing changes are fetched and applied, and the user's actions are applied again on top.
 *  - Changes from others are applied with the formula values their author's engine computed, so
 *    that every browser ends up with exactly the same data (even for formulas like NOW()).
 *  - A browser that missed changes (e.g. while disconnected) notices the gap in their numbers
 *    and fetches them. If the server no longer has them (they get pruned once covered by newer
 *    snapshots), the document needs reopening, which loads the latest snapshot.
 *
 * Keys (see EncryptionTypes.ts): changes and snapshots are encrypted with the current document
 * key. When a key is flagged for replacement (someone who held it lost access), the next edit
 * first creates its replacement; the key change is recorded in the history, so all browsers
 * switch keys at the same point.
 *
 * The server can't check changes (it can't read them), and any member holding the document key
 * can make one. So each browser checks the changes it receives: those it can't decrypt or apply
 * are skipped. Every browser comes to the same conclusion (it depends only on the history and on
 * what the server says about keys), so they all skip the same changes, and keep the same document.
 *
 * The rest of the client sees nothing of this: it gets the same doc actions and action groups it
 * would get from the server for a regular document. This class has no browser dependencies, so
 * that it can be tested under Node; the engine, relay and vault are supplied by the caller.
 */
import { LocalActionBundle } from "app/common/ActionBundle";
import { ActionGroup, MinimalActionGroup } from "app/common/ActionGroup";
import { summarizeAction } from "app/common/ActionSummarizer";
import { createEmptyActionSummary } from "app/common/ActionSummary";
import {
  ApplyUAOptions, ApplyUAResult, QueryResult, ServerQuery, TableFetchResult,
} from "app/common/ActiveDocAPI";
import { DocAction, TableDataAction, UserAction } from "app/common/DocActions";
import { DocData } from "app/common/DocData";
import {
  decryptBundle, decryptKeyRecord, decryptSnapshot, DocChangeBundle, DocSnapshotPayload,
  encryptBundle, encryptKeyRecord, encryptSnapshot,
} from "app/common/encryption/EncryptedPayloads";
import { base64ToBytes, bytesToBase64, KeyRecipient, sha256Hex } from "app/common/encryption/EncryptionCrypto";
import {
  Base64, DOC_SCOPE, EncryptedActionRecord, EncryptedDocOpenResult,
  EncryptedPushResult, EncryptedSnapshotRecord, EncryptionKeysResult,
  EncryptionMember, KeyChangeRecord, makeKeyId, NewKeyRequest,
} from "app/common/encryption/EncryptionTypes";
import { Keyring, MissingKeyError, TamperedKeysError } from "app/common/encryption/Keyring";
import { IDataEngine } from "app/common/encryption/PyodideEngine";

import { Mutex } from "async-mutex";
import flatten from "lodash/flatten";
import isEqual from "lodash/isEqual";

/** The server side of an encrypted document, as LocalActiveDoc needs it. */
export interface IEncryptionRelay {
  fetchActions(afterActionNum: number): Promise<EncryptedActionRecord[]>;
  pushAction(baseActionNum: number, keyId: string, payload: Base64): Promise<EncryptedPushResult>;
  // Snapshots may be too big for a single message: the relay moves them by parts.
  saveSnapshot(actionNum: number, keyId: string, payload: Uint8Array, options?: { compact?: boolean }): Promise<void>;
  // The payload of a snapshot returned by opening the document, if it wasn't included.
  fetchSnapshot(snapshot: EncryptedSnapshotRecord): Promise<Uint8Array>;
  getKeys(): Promise<EncryptionKeysResult>;
  listMembers(): Promise<EncryptionMember[]>;
  // With `snapshot`, it's saved along with the key change (see NewKeyRequest).
  createKey(request: NewKeyRequest, snapshot?: { payload: Uint8Array, compact: boolean }): Promise<EncryptedPushResult>;
}

/** What GristDoc expects to receive for each change (see CommDocUserAction). */
export interface LocalDocUserAction {
  docActions: DocAction[];
  actionGroup: ActionGroup;
  fromSelf: boolean;
  rowCount: number;
}

export interface LocalActiveDocOptions {
  engine: IDataEngine;
  relay: IEncryptionRelay;
  keyring: Keyring;
  // The user, as passed to the data engine (for trigger formulas using `user`); see User.toJSON().
  engineUser: object;
  // How the user appears in the history of the document.
  userName: string;
  canEdit: boolean;
  onDocUserAction: (action: LocalDocUserAction) => void;
  // How the encryption service identifies a member (needed to give them keys), if it can.
  vaultIdFor: (member: { userId: number, vaultUserId: string | null }) => string | null;
  // Save a new snapshot when there are at least this many changes since the latest one.
  snapshotEvery?: number;
  // How many recent changes to keep in memory (for undo and the history panel).
  maxHistory?: number;
  // Used when this browser creates the document.
  newDocSettings?: { timezone: string, locale: string };
  // Called for changes from others that can't be applied (see the comment at the top): they're
  // skipped.
  onInvalidChange?: (change: InvalidChange) => void;
  // Called when keys flagged for replacement couldn't be replaced before an edit: the edit still
  // goes through with the current keys, and replacing them is tried again on the next one.
  onRotationFailed?: (error: Error) => void;
  // Called as each step of opening the document is done (to measure them).
  onOpenStep?: (step: string) => void;
  log?: (...args: any[]) => void;
}

export interface InvalidChange {
  actionNum: number;
  userId: number | null;
  reason: string;
  skipped: boolean;     // Whether the change was skipped altogether.
}

/** Thrown when the document can't be followed anymore, and must be reopened. */
export class NeedsReloadError extends Error {}

// A snapshot ready to be saved (see _buildSnapshot()).
interface BuiltSnapshot {
  actionNum: number;
  keyId: string;
  payload: Uint8Array;
}

interface HistoryEntry {
  actionNum: number;
  actionHash: string;
  bundle: DocChangeBundle;
  fromSelf: boolean;
}

// Engine output for apply_user_actions (see main.py), i.e. a SandboxActionBundle.
interface EngineResult {
  stored: [number, DocAction][];
  undo: [number, DocAction][];
  retValues: any[];
  rowCount: { total: number };
}

const MAX_PUSH_ATTEMPTS = 20;
const TOO_FAST_ERROR = "Could not save change: the document is changing too fast, please retry";

// Formulas depending on the current time are updated hourly, by one member for all.
const CURRENT_TIME_UPDATE_MS = 60 * 60 * 1000;

interface PushFlags {
  internal?: boolean;
  skipIfEmpty?: boolean;
}

/** Raised to stop retrying a push (see _retryOnConflict). */
const CONFLICT = Symbol("conflict");

export class LocalActiveDoc {
  /**
   * Loads a document from what the server returned on opening it: the latest snapshot and the
   * changes since. If there is neither, and options.newDocSettings is set, creates the document
   * (its initial state then gets saved as the first snapshot).
   */
  public static async open(options: LocalActiveDocOptions,
    openResult: EncryptedDocOpenResult): Promise<LocalActiveDoc> {
    const doc = new LocalActiveDoc(options);
    await doc._load(openResult);
    return doc;
  }

  public docData: DocData;

  private _engine: IDataEngine;
  private _relay: IEncryptionRelay;
  private _keyring: Keyring;
  private _mutex = new Mutex();
  private _head = 0;
  private _snapshotNum = 0;
  private _history = new Map<number, HistoryEntry>();
  private _rowCount = 0;
  private _bundling = false;
  private _lastOwnActionNum = 0;
  private _log: (...args: any[]) => void;
  private _closed = false;
  // Why the document can't be used anymore, if not just closed (e.g. keys it can't trust).
  private _closedBy?: Error;
  // While loading, nobody is listening for changes yet: they are reflected in what gets fetched.
  private _loading = true;
  private _memberLabels = new Map<number, string>();
  // The document key the latest snapshot is encrypted with.
  private _snapshotKeyId: string | null = null;
  // When formulas depending on the current time were last updated (by anyone), as known here.
  private _lastTimeUpdateMs = 0;
  private _nextQuerySubId = 1;

  private constructor(private _options: LocalActiveDocOptions) {
    this._engine = _options.engine;
    this._relay = _options.relay;
    this._keyring = _options.keyring;
    this._log = _options.log || (() => {});
  }

  // The member's user id (as the data engine knows it).
  private get _userId(): number | null {
    return (this._options.engineUser as { UserID?: number }).UserID ?? null;
  }

  /** The number of the latest change applied locally. */
  public get head() { return this._head; }

  public get canEdit() { return this._options.canEdit; }

  public get keyring() { return this._keyring; }

  /** The metadata tables, as returned to the client when opening a document. */
  public async fetchMetaTables(): Promise<{ [tableId: string]: TableDataAction }> {
    return this._exclusive(() => this._engine.call("fetch_meta_tables"));
  }

  /** Recent changes, for the client's undo stack (none are undoable after reopening). */
  public getRecentMinimalActions(): MinimalActionGroup[] {
    return [...this._history.values()].map(h => ({
      actionNum: h.actionNum,
      actionHash: h.actionHash,
      fromSelf: false,
      linkId: h.bundle.info.linkId,
      otherId: h.bundle.info.otherId,
      rowIdHint: 0,
      isUndo: getPrimaryAction(h.bundle) === "ApplyUndoActions",
    }));
  }

  public async fetchTable(tableId: string): Promise<TableFetchResult> {
    return this._exclusive(async () => ({ tableData: await this._engine.call("fetch_table", tableId) }));
  }

  /**
   * Serves the rows of a table matching a query, as the server does for "on-demand" tables
   * (which it doesn't load into its data engine). Here all tables are in the engine anyway: this
   * just filters them. Every change gets to the client anyway, so there's no subscription to keep.
   */
  public async useQuerySet(query: ServerQuery): Promise<QueryResult> {
    const { tableData } = await this.fetchTable(query.tableId);
    const [, tableId, rowIds, columns] = tableData;
    const filters = Object.entries(query.filters || {});
    const kept: number[] = [];
    for (const [i] of rowIds.entries()) {
      if (filters.every(([colId, values]) => values.some(v => isEqual(v, columns[colId]?.[i])))) { kept.push(i); }
      if (query.limit && kept.length >= query.limit) { break; }
    }
    const filtered: TableDataAction = ["TableData", tableId, kept.map(i => rowIds[i]),
      Object.fromEntries(Object.entries(columns).map(([colId, values]) => [colId, kept.map(i => values[i])]))];
    return { tableData: filtered, querySubId: this._nextQuerySubId++ };
  }

  public async applyUserActions(actions: UserAction[], options?: ApplyUAOptions): Promise<ApplyUAResult> {
    this._assertCanEdit();
    return this._exclusive(() => this._applyAndPush(actions, options || {}));
  }

  /** Redo (or undo, if `undo` is set) changes identified by number and hash. */
  public async applyUserActionsById(actionNums: number[], actionHashes: string[], undo: boolean,
    options?: ApplyUAOptions): Promise<ApplyUAResult> {
    this._assertCanEdit();
    return this._exclusive(async () => {
      const entries = actionNums.map((actionNum, i) => {
        const entry = this._history.get(actionNum);
        if (!entry) { throw new Error(`Could not find actionNum ${actionNum}`); }
        if (entry.actionHash !== actionHashes[i]) {
          throw new Error(`Hash mismatch for actionNum ${actionNum}: ` +
            `expected ${actionHashes[i]} but got ${entry.actionHash}`);
        }
        return entry;
      });
      const actions: UserAction[] = undo ?
        [["ApplyUndoActions", flatten(entries.map(e => e.bundle.undo))]] :
        flatten(entries.map(e => e.bundle.userActions));
      return this._applyAndPush(actions, options || {});
    });
  }

  /** Called with each change the server broadcasts (changes from other browsers). */
  public async receiveAction(record: EncryptedActionRecord): Promise<void> {
    return this._exclusive(() => this._catchUp([record]));
  }

  /** Fetches and applies any changes the server has that we don't. */
  public async sync(): Promise<void> {
    return this._exclusive(() => this._catchUp([]));
  }

  public startBundleUserActions() { this._bundling = true; this._lastOwnActionNum = 0; }
  public stopBundleUserActions() { this._bundling = false; this._lastOwnActionNum = 0; }

  public async findColFromValues(values: any[], n: number, optTableId?: string): Promise<number[]> {
    return this._exclusive(() => this._engine.call("find_col_from_values", values, n, optTableId));
  }

  public async getFormulaError(tableId: string, colId: string, rowId: number): Promise<any> {
    return this._exclusive(() => this._engine.call("get_formula_error", tableId, colId, rowId));
  }

  public async autocomplete(txt: string, tableId: string, columnId: string, rowId: number | null): Promise<any> {
    return this._exclusive(() =>
      this._engine.call("autocomplete", txt, tableId, columnId, rowId, this._options.engineUser));
  }

  /** Returns the Python code generated for the document's formulas (for the "Code view" page). */
  public async fetchPythonCode(): Promise<string> {
    return this._exclusive(() => this._engine.call("fetch_table_schema"));
  }

  /** Recent changes, with summaries, for the document's history. */
  public getActionSummaries(): ActionGroup[] {
    return [...this._history.values()].map(h =>
      makeActionGroup(h.bundle, h.bundle.stored, h.bundle.undo, h.bundle.retValues,
        { actionNum: h.actionNum, actionHash: h.actionHash, fromSelf: false }));
  }

  /**
   * Saves a snapshot of the document now (normally done automatically every few changes). With
   * `compact`, the server drops older snapshots and changes, e.g. so that content made private
   * is no longer available in readable form.
   */
  public async saveSnapshot(options: { compact?: boolean } = {}): Promise<void> {
    this._assertCanEdit();
    return this._exclusive(() => this._saveSnapshot(options));
  }

  /**
   * Keeps formulas that depend on the current time up to date. Like the server does every hour
   * for regular documents; the result is shared like any other change.
   */
  public async updateCurrentTime(): Promise<void> {
    if (!this.canEdit) { return; }
    return this._exclusive(async () => {
      // Every member's browser calls this: only one needs to do it.
      if (Date.now() - this._lastTimeUpdateMs < CURRENT_TIME_UPDATE_MS) { return; }
      await this._applyAndPush([["UpdateCurrentTime"]], {}, { internal: true, skipIfEmpty: true });
      this._lastTimeUpdateMs = Date.now();
    });
  }

  /** Gets the latest state of keys (e.g. when the server says they changed). */
  public async refreshKeys(): Promise<void> {
    return this._exclusive(() => this._keyring.refresh());
  }

  /** Replaces keys flagged for replacement now, rather than on the next edit. */
  public async rotateKeys(): Promise<void> {
    if (!this.canEdit) { return; }
    return this._exclusive(() => this._rotateKeysIfNeeded());
  }

  public close() { this._closed = true; }

  private async _load(openResult: EncryptedDocOpenResult) {
    if (openResult.snapshot) {
      const record = openResult.snapshot;
      const step = (name: string) => this._options.onOpenStep?.(name);
      const payload = record.payload ? base64ToBytes(record.payload) : await this._relay.fetchSnapshot(record);
      step(`fetch snapshot (${Math.round(payload.length / 1024)} KB)`);
      const snapshot = await decryptSnapshot(this._keyring, record.keyId, payload);
      step("decrypt snapshot");
      if (snapshot.actionNum !== record.actionNum) { throw new Error("Encrypted snapshot doesn't match the document"); }
      this._head = this._snapshotNum = snapshot.actionNum;
      this._snapshotKeyId = record.keyId;
      // What members recorded of keys (documents from before such records start one from what
      // the server says now).
      if (snapshot.keyHistory) {
        this._keyring.setHistory(snapshot.keyHistory);
      } else {
        await this._keyring.initHistory();
      }
      await this._loadSnapshot(snapshot);
      step("load snapshot into engine");
    } else if (openResult.actions.length > 0 || openResult.head > 0) {
      throw new Error("Encrypted document has changes but no snapshot to apply them to");
    } else if (this._options.newDocSettings) {
      await this._keyring.initHistory();
      await this._createNewDoc(this._options.newDocSettings);
      await this._saveSnapshot();
    } else {
      throw new Error("Encrypted document is not initialized yet");
    }
    await this._engine.call("initialize", null);
    this._options.onOpenStep?.("initialize engine");
    // As the server does when it opens a document, evaluate all formulas (so the engine learns
    // what they depend on), but keeping the values everyone shares: re-evaluating NOW() or
    // RANDBETWEEN() in each browser would give each different values. This must come before
    // applying any change, which would evaluate them.
    await this._engine.call("calculate_exactly", this._options.engineUser);
    this._options.onOpenStep?.("calculate formulas");
    this.docData = new DocData(tableId => this.fetchTable(tableId), await this._engine.call("fetch_meta_tables"));
    // Changes since the snapshot; there may be more on the server than were returned.
    const headBefore = this._head;
    await this._catchUp(openResult.actions);
    this._options.onOpenStep?.(`apply changes since snapshot (${this._head - headBefore})`);

    this._loading = false;
    if (this.canEdit && this._isSnapshotDue()) { await this._saveSnapshot(); }
  }

  private async _createNewDoc(settings: { timezone: string, locale: string }) {
    await this._engine.call("load_empty");
    await this._engine.call("apply_user_actions", [["InitNewDoc"]]);
    // Like a regular new document (see GRIST_DOC_WITH_TABLE1_SQL).
    await this._engine.call("apply_user_actions", [
      ["UpdateRecord", "_grist_DocInfo", 1, {
        timezone: settings.timezone,
        documentSettings: JSON.stringify({ locale: settings.locale, engine: "python3" }),
      }],
      ["AddEmptyTable", null],
    ]);
  }

  private async _loadSnapshot(snapshot: DocSnapshotPayload) {
    let tables = snapshot.tables;
    const docVersion = tables._grist_DocInfo?.[3].schemaVersion?.[0];
    const engineVersion = await this._engine.call("get_version");
    if (typeof docVersion !== "number") { throw new Error("Encrypted snapshot has no schema version"); }
    if (docVersion > engineVersion) {
      throw new Error(`Document was saved by a newer version of Grist (schema ${docVersion} > ${engineVersion})`);
    }
    if (docVersion < engineVersion) {
      tables = await this._migrate(tables);
    }
    const others: string[] = await this._engine.call("load_meta_tables_repr",
      tables._grist_Tables, tables._grist_Tables_column);
    for (const tableId of others) {
      await this._engine.call("load_table_repr", tables[tableId] || ["TableData", tableId, [], {}]);
    }
  }

  /** Brings a snapshot made by an older version of Grist up to the current schema. */
  private async _migrate(tables: { [tableId: string]: TableDataAction }) {
    const migrations: DocAction[] = await this._engine.call("create_migrations_repr", tables);
    this._log("Migrating encrypted snapshot", migrations.length);
    const docData = new DocData(async tableId => ({ tableData: tables[tableId] }), null);
    for (const tableId of Object.keys(tables)) { await docData.syncTable(tableId); }
    for (const action of migrations) { docData.receiveAction(action); }
    const result: { [tableId: string]: TableDataAction } = {};
    for (const [tableId, tableData] of docData.getTables()) {
      result[tableId] = tableData.getTableDataAction();
    }
    return result;
  }

  /**
   * Pushes something to the history (calling tryOnce, which returns CONFLICT if the server
   * refused it), catching up and retrying when others' changes got in first.
   */
  private async _retryOnConflict<T>(tryOnce: () => Promise<T | typeof CONFLICT>): Promise<T> {
    for (let attempt = 1; ; attempt++) {
      const result = await tryOnce();
      if (result !== CONFLICT) { return result; }
      await this._catchUp([]);
      if (attempt >= MAX_PUSH_ATTEMPTS) { throw new Error(TOO_FAST_ERROR); }
    }
  }

  private async _exclusive<T>(callback: () => Promise<T>): Promise<T> {
    return this._mutex.runExclusive(async () => {
      if (this._closed) { throw this._closedBy || new Error("Document is closed"); }
      return callback();
    });
  }

  private _assertCanEdit() {
    if (!this.canEdit) { throw new Error("No write access"); }
  }

  private _snapshotEvery() { return this._options.snapshotEvery ?? 50; }

  /**
   * Applies user actions locally, and pushes the result to the server, retrying on top of
   * others' changes until accepted. Must be called while holding the mutex.
   *
   * A change is only ever shared once accepted by the server, which only accepts it on top of
   * the latest change, and encrypted with the current document key. If someone else's change, or
   * a new key, got in first, the change is undone locally, and computed again on top of the
   * latest state (with the new key, if the member got it: otherwise, it fails).
   */
  private async _applyAndPush(actions: UserAction[], options: ApplyUAOptions,
    flags: PushFlags = {}): Promise<ApplyUAResult> {
    return this._retryOnConflict(() => this._tryApplyAndPush(actions, options, flags));
  }

  /** One attempt of _applyAndPush(): returns CONFLICT if the server refused the change. */
  private async _tryApplyAndPush(actions: UserAction[], options: ApplyUAOptions,
    flags: PushFlags = {}): Promise<ApplyUAResult | typeof CONFLICT> {
    if (!this._loading) { await this._tryRotatingKeys(); }
    const result: EngineResult = await this._engine.call("apply_user_actions", actions, this._options.engineUser);
    const stored = result.stored.map(env => env[1]);
    const undo = result.undo.map(env => env[1]);
    if (stored.length === 0 && (flags.skipIfEmpty || !flags.internal)) {
      // Nothing changed, so there's nothing to share.
      return { actionNum: 0, actionHash: null, retValues: result.retValues, isModification: false };
    }
    const bundle: DocChangeBundle = {
      v: 1,
      userActions: actions,
      stored,
      undo,
      retValues: result.retValues,
      info: {
        time: Date.now(),
        user: this._options.userName,
        inst: "encrypted",
        desc: options.desc,
        otherId: options.otherId || 0,
        linkId: options.linkId || (this._bundling ? this._lastOwnActionNum : 0),
      },
      ...(flags.internal ? { internal: true } : {}),
    };
    let pushResult: EncryptedPushResult;
    let payload: Uint8Array;
    try {
      payload = await encryptBundle(this._keyring, this._keyring.currentKeyId(DOC_SCOPE), bundle);
      pushResult = await this._relay.pushAction(this._head, this._keyring.currentKeyId(DOC_SCOPE),
        bytesToBase64(payload));
    } catch (e) {
      // We don't know if it got through. Revert locally, then check with the server: if it did
      // get through, we'll get it back from there like anyone else's change.
      await this._revert(undo);
      await this._catchUp([]).catch(err => this._log("Could not catch up after failed push", err));
      throw e;
    }
    if (!pushResult.accepted) {
      // Someone else's change got in first (or the document key changed). Undo ours, catch up,
      // and try again.
      this._log(`Push of change on top of ${this._head} refused (server at ${pushResult.head}), retrying`);
      await this._revert(undo);
      return CONFLICT;
    }
    const actionNum = pushResult.actionNum;
    const actionHash = await sha256Hex(payload);
    this._head = actionNum;
    this._rowCount = result.rowCount.total;
    if (!flags.internal) { this._lastOwnActionNum = actionNum; }
    this._noteTimeUpdate(bundle);
    this._remember({ actionNum, actionHash, bundle, fromSelf: true });
    this._emit(bundle, stored, undo, result.retValues, { actionNum, actionHash, fromSelf: true });
    this._maybeSnapshotSoon();
    return { actionNum, actionHash, retValues: result.retValues, isModification: stored.length > 0 };
  }

  /** Undoes a change applied locally (not shared), restoring formula values exactly. */
  private async _revert(undo: DocAction[]) {
    if (undo.length === 0) { return; }
    // (Undo actions are listed in reverse order, as ApplyUndoActions takes them.)
    await this._engine.call("apply_doc_actions_exactly", [...undo].reverse(), this._options.engineUser);
  }

  /**
   * Applies the given changes (typically just received from the server), after fetching any
   * the server has that precede them or that we don't have. Must be called while holding the mutex.
   */
  private async _catchUp(records: EncryptedActionRecord[]) {
    let pending = records.filter(r => r.actionNum > this._head).sort((a, b) => a.actionNum - b.actionNum);
    if (records.length === 0) {
      // Asked to sync: get everything after our head.
      pending = await this._fetchAllAfter(this._head);
    }
    for (let i = 0; i < pending.length; i++) {
      const record = pending[i];
      if (record.actionNum <= this._head) { continue; }
      if (record.actionNum !== this._head + 1) {
        // We missed some changes (e.g. while disconnected): get them, with all that follow.
        pending = await this._fetchAllAfter(this._head);
        if (pending[0]?.actionNum !== this._head + 1) {
          // The server pruned changes we missed (they are covered by snapshots).
          throw new NeedsReloadError("This document changed too much while you were away: please reload it");
        }
        i = -1;
        continue;
      }
      await this._applyRemote(record);
    }
  }

  private async _fetchAllAfter(actionNum: number): Promise<EncryptedActionRecord[]> {
    const result: EncryptedActionRecord[] = [];
    for (;;) {
      const batch = await this._relay.fetchActions(actionNum);
      if (batch.length === 0) { return result; }
      // Each batch must move forward, in order (or we'd never be done).
      for (const record of batch) {
        if (!(record.actionNum > actionNum)) { throw new Error("Invalid changes received from the server"); }
        actionNum = record.actionNum;
        result.push(record);
      }
    }
  }

  private async _applyRemote(record: EncryptedActionRecord) {
    if (record.kind === "key") {
      // A new key: get our copy of it, if we have one. Later entries use it.
      await this._keyring.refresh();
      await this._checkKeyEntry(record);
      this._head = record.actionNum;
      return;
    }
    const payload = base64ToBytes(record.payload);
    let bundle: DocChangeBundle;
    try {
      if (record.keyId !== this._keyring.keyIdAt(DOC_SCOPE, record.actionNum)) {
        throw new Error("not encrypted with the document key");
      }
      bundle = await decryptBundle(this._keyring, record.keyId, payload);
    } catch (e) {
      // Not having the key isn't a problem with the change: the member lost access.
      if (e instanceof MissingKeyError) { throw e; }
      return this._skipChange(record, e);
    }
    let result: EngineResult;
    try {
      result = await this._engine.call("apply_doc_actions_exactly", bundle.stored, this._options.engineUser);
    } catch (e) {
      return this._skipChange(record, e);
    }
    const localStored = result.stored.map(env => env[1]);
    const undo = result.undo.map(env => env[1]);
    const actionHash = await sha256Hex(payload);
    this._head = record.actionNum;
    this._rowCount = result.rowCount.total;
    // Keep the author's view of the change for history and redo, but our own undo (for our data).
    // The author is the one the server says made the change.
    const info = { ...bundle.info, user: await this._memberLabel(record.userId) };
    const localBundle: DocChangeBundle = { ...bundle, info, undo };
    this._noteTimeUpdate(bundle);
    this._remember({ actionNum: record.actionNum, actionHash, bundle: localBundle, fromSelf: false });
    this._emit(localBundle, localStored, undo, bundle.retValues,
      { actionNum: record.actionNum, actionHash, fromSelf: false });
  }

  /**
   * Checks a key entry of the history against what the member who made it recorded (see
   * KeyHistory), and records it: the server can't make up key changes. Throws TamperedKeysError
   * if it doesn't check out (the document can't be used safely then).
   */
  private async _checkKeyEntry(entry: EncryptedActionRecord) {
    if (!this._keyring.history) { return; }
    let record: KeyChangeRecord;
    try {
      if (!entry.payload) {
        // Entries from before members recorded key changes: only those the record knows of.
        const history = this._keyring.history;
        const known = history.keys.some(k => k.keyId === entry.keyId && k.actionNum === entry.actionNum) ||
          history.bindings.some(b => b.releasedAt === entry.actionNum);
        if (!known) { throw new Error(`key change ${entry.actionNum} wasn't recorded by a member`); }
        return;
      }
      const docKeyBefore = this._keyring.keyIdAt(DOC_SCOPE, entry.actionNum - 1);
      if (!docKeyBefore) { throw new Error("no document key before it"); }
      record = await decryptKeyRecord(this._keyring, docKeyBefore, base64ToBytes(entry.payload));
      if (record.actionNum !== entry.actionNum || record.keyId !== entry.keyId) {
        throw new Error(`key change ${entry.actionNum} doesn't match what was recorded`);
      }
    } catch (e) {
      if (e instanceof MissingKeyError) { throw e; }
      this._closed = true;
      this._closedBy = e instanceof TamperedKeysError ? e : new TamperedKeysError(String(e?.message || e));
      throw this._closedBy;
    }
    this._keyring.recordKeyChange(record);
  }

  private _noteTimeUpdate(bundle: DocChangeBundle) {
    if (getPrimaryAction(bundle) === "UpdateCurrentTime") {
      this._lastTimeUpdateMs = Math.max(this._lastTimeUpdateMs, bundle.info.time);
    }
  }

  /**
   * Skips a change from someone else that can't be applied (see the comment at the top): every
   * browser skips it alike.
   */
  private _skipChange(record: EncryptedActionRecord, error: unknown) {
    this._head = record.actionNum;
    this._reportInvalid(record, String((error as Error)?.message || error), true);
  }

  private _reportInvalid(record: EncryptedActionRecord, reason: string, skipped: boolean) {
    this._log(`Skipping change ${record.actionNum} by user ${record.userId}: ${reason}`);
    this._options.onInvalidChange?.({ actionNum: record.actionNum, userId: record.userId, reason, skipped });
  }

  /** How a member appears in the history (their email, as the server knows it). */
  private async _memberLabel(userId: number | null): Promise<string> {
    if (userId === null) { return "?"; }
    if (!this._memberLabels.has(userId)) {
      try {
        for (const member of await this._relay.listMembers()) {
          this._memberLabels.set(member.userId, member.email || member.name);
        }
      } catch (e) {
        this._log("Could not list members", e);
      }
    }
    return this._memberLabels.get(userId) ?? `#${userId}`;
  }

  /**
   * Creates a new key for a scope, recorded after the latest change. If `replacing` is given,
   * that's the key it replaces: if someone else replaced it meanwhile, returns null. Holds the
   * mutex.
   */
  private async _createKey(scope: string, recipients: (KeyRecipient & { userId: number })[],
    replacing?: string): Promise<string | null> {
    const wraps = await this._keyring.vault.createDocumentKey(recipients);
    const keyId = makeKeyId(scope);
    const myVaultId = recipients.find(r => r.userId === this._userId)?.vaultUserId;
    const myWrap = myVaultId ? wraps.get(myVaultId) : undefined;
    // (A key nobody here could read would make what gets encrypted with it unreadable.)
    if (myVaultId && !myWrap) { throw new Error("The key service didn't make your own copy of the new key"); }
    const request: NewKeyRequest = {
      scope,
      keyId,
      wraps: recipients.filter(r => wraps.has(r.vaultUserId)).map((r) => {
        const wrap = wraps.get(r.vaultUserId)!;
        return { userId: r.userId, wrappedKey: bytesToBase64(wrap.wrappedKey), keyVersion: wrap.keyVersion };
      }),
      baseActionNum: this._head,
    };
    return this._retryOnConflict(async () => {
      if (replacing && this._keyring.currentKey(scope)?.keyId !== replacing) { return null; }
      request.baseActionNum = this._head;
      // What members record of the change (see KeyHistory), encrypted with the document key before it.
      const keyRecord: KeyChangeRecord = {
        v: 1, actionNum: this._head + 1, scope, keyId,
        ...(myWrap ? { check: await this._keyring.makeCheck(keyId, myWrap) } : {}),
      };
      const docKeyBefore = this._keyring.keyIdAt(DOC_SCOPE, this._head);
      if (docKeyBefore) {
        request.record = bytesToBase64(await encryptKeyRecord(this._keyring, docKeyBefore, keyRecord));
      }
      const historyBefore = this._keyring.history;
      // The document under the new key goes along with it (so that members given only the new key
      // can open it), if it can be made.
      let built: BuiltSnapshot | null = null;
      let result: EncryptedPushResult | undefined;
      try {
        if (myWrap) { built = await this._snapshotWithKey({ keyId, scope, wrap: myWrap }, keyRecord); }
        result = await this._relay.createKey(request, built ? { payload: built.payload, compact: false } : undefined);
      } finally {
        // Forget the pending key (see _snapshotWithKey()), and learn the outcome.
        if (!result?.accepted) { this._keyring.setHistory(historyBefore); }
        await this._keyring.refresh();
      }
      if (!result.accepted) { return CONFLICT; }
      this._keyring.recordKeyChange(keyRecord);
      this._head = result.actionNum;
      if (built) { this._noteSnapshot(built); }
      return keyId;
    });
  }

  /**
   * Builds the snapshot of the document as it will be once a key is created (see _createKey()),
   * with the key added to the keyring as pending. Returns null if it can't be made by this member.
   */
  private async _snapshotWithKey(key: { keyId: string, scope: string,
    wrap: { wrappedKey: Uint8Array, keyVersion: number } }, record: KeyChangeRecord): Promise<BuiltSnapshot | null> {
    const actionNum = this._head + 1;
    this._keyring.addPendingKey(
      { keyId: key.keyId, scope: key.scope, current: true, rotateOnNextEdit: false, actionNum },
      key.wrap);
    // (The snapshot carries the record of keys as it will be.)
    this._keyring.recordKeyChange(record);
    if (!this._keyring.canUseScope(DOC_SCOPE)) { return null; }
    const tables: { [tableId: string]: TableDataAction } = await this._engine.call("fetch_all_tables");
    return this._buildSnapshot(actionNum, tables);
  }

  /**
   * Like _rotateKeysIfNeeded(), before an edit: a failure (e.g. the encryption service being
   * unavailable) doesn't block editing. Nothing was changed then (a key and the document under it
   * are saved together, or not at all), and the keys stay flagged, so it's tried again next time.
   * Meanwhile, those who lost access no longer get changes from the server.
   */
  private async _tryRotatingKeys() {
    try {
      await this._rotateKeysIfNeeded();
    } catch (e) {
      this._log("Could not replace keys, will try again on the next edit", e);
      this._options.onRotationFailed?.(e as Error);
    }
  }

  /**
   * Replaces keys flagged for replacement (because someone who held them lost access), giving
   * the new ones to members who held the old ones. Holds the mutex.
   */
  private async _rotateKeysIfNeeded() {
    const scopes = this._keyring.scopesToRotate();
    if (scopes.length === 0) { return; }
    const members = await this._relay.listMembers();
    for (const scope of scopes) {
      const current = this._keyring.currentKey(scope);
      if (!current?.rotateOnNextEdit) { continue; }   // Someone else did it meanwhile.
      const recipients = members
        .filter(m => m.keyIds.includes(current.keyId))
        .map(m => ({ userId: m.userId, vaultUserId: this._options.vaultIdFor(m)!, email: m.email, name: m.name }))
        .filter(r => r.vaultUserId);
      this._log(`Replacing the key of ${scope}, for ${recipients.length} member(s)`);
      try {
        await this._createKey(scope, recipients, current.keyId);
      } catch (e) {
        // Someone else may have replaced it first.
        await this._keyring.refresh();
        if (this._keyring.currentKey(scope)?.keyId === current.keyId) { throw e; }
      }
    }
    // Save the document under the new keys (members given only the new ones can then open it).
    await this._saveSnapshot();
  }

  private _remember(entry: HistoryEntry) {
    this._history.set(entry.actionNum, entry);
    const maxHistory = this._options.maxHistory ?? 100;
    for (const actionNum of this._history.keys()) {
      if (this._history.size <= maxHistory) { break; }
      this._history.delete(actionNum);
    }
  }

  private _emit(bundle: DocChangeBundle, stored: DocAction[], undo: DocAction[], retValues: any[],
    meta: { actionNum: number, actionHash: string, fromSelf: boolean }) {
    for (const action of stored) { this.docData.receiveAction(action); }
    if (this._loading) { return; }
    const actionGroup = makeActionGroup(bundle, stored, undo, retValues, meta);
    this._options.onDocUserAction({
      docActions: stored, actionGroup, fromSelf: meta.fromSelf, rowCount: this._rowCount,
    });
  }

  /** Whether a new snapshot should be saved: after enough changes, or under a new key. */
  private _isSnapshotDue(): boolean {
    if (this._head - this._snapshotNum >= this._snapshotEvery()) { return true; }
    const keyId = this._keyring.currentKey(DOC_SCOPE)?.keyId;
    return Boolean(keyId && this._snapshotKeyId && keyId !== this._snapshotKeyId);
  }

  private _maybeSnapshotSoon() {
    if (!this._isSnapshotDue()) { return; }
    // Don't hold up the change that triggered it.
    setTimeout(() => {
      if (this._closed) { return; }
      this._exclusive(() => this._saveSnapshot()).catch(e => this._log("Saving snapshot failed", e));
    }, 0);
  }

  /** Saves a snapshot of the document as of the latest change. */
  private async _saveSnapshot(options: { compact?: boolean } = {}) {
    if (!this._keyring.canUseScope(DOC_SCOPE)) { return; }
    const keyId = this._keyring.currentKeyId(DOC_SCOPE);
    if (this._snapshotNum === this._head && this._head > 0 && !options.compact && this._snapshotKeyId === keyId) {
      return;
    }
    const tables: { [tableId: string]: TableDataAction } = await this._engine.call("fetch_all_tables");
    const built = await this._buildSnapshot(this._head, tables);
    await this._relay.saveSnapshot(built.actionNum, built.keyId, built.payload, options);
    this._noteSnapshot(built);
  }

  /** Builds a snapshot of the given tables as of actionNum, encrypted with the current document key. */
  private async _buildSnapshot(actionNum: number,
    tables: { [tableId: string]: TableDataAction }): Promise<BuiltSnapshot> {
    const keyId = this._keyring.currentKeyId(DOC_SCOPE);
    const snapshot: DocSnapshotPayload = {
      v: 1,
      actionNum,
      tables,
      ...(this._keyring.history ? { keyHistory: this._keyring.history } : {}),
    };
    return { actionNum, keyId, payload: await encryptSnapshot(this._keyring, keyId, snapshot) };
  }

  // Once a snapshot was saved.
  private _noteSnapshot(built: BuiltSnapshot) {
    this._snapshotNum = built.actionNum;
    this._snapshotKeyId = built.keyId;
  }
}

function getPrimaryAction(bundle: DocChangeBundle): string {
  return String((bundle.userActions[0] || [""])[0]);
}

/** Builds the ActionGroup the client expects for a change (see asActionGroup on the server). */
function makeActionGroup(bundle: DocChangeBundle, stored: DocAction[], undo: DocAction[], retValues: any[],
  meta: { actionNum: number, actionHash: string, fromSelf: boolean }): ActionGroup {
  const localActionBundle: LocalActionBundle = {
    actionNum: meta.actionNum,
    actionHash: meta.actionHash,
    parentActionHash: null,
    envelopes: [],
    info: [0, bundle.info],
    stored: stored.map(a => [0, a]),
    calc: [],
    undo,
    userActions: bundle.userActions,
  };
  let rowIdHint = 0;
  for (const [i, action] of bundle.userActions.entries()) {
    if (action[0] === "AddRecord") { rowIdHint = retValues[i]; break; }
    if (action[0] === "BulkAddRecord") { rowIdHint = retValues[i]?.[0]; break; }
  }
  const primaryAction = getPrimaryAction(bundle);
  let actionSummary;
  try {
    actionSummary = summarizeAction(localActionBundle);
  } catch (e) {
    actionSummary = createEmptyActionSummary();
  }
  return {
    actionNum: meta.actionNum,
    actionHash: meta.actionHash,
    desc: bundle.info.desc,
    actionSummary,
    fromSelf: meta.fromSelf,
    linkId: bundle.info.linkId,
    otherId: bundle.info.otherId,
    time: bundle.info.time,
    user: bundle.info.user,
    rowIdHint: rowIdHint || 0,
    primaryAction,
    isUndo: primaryAction === "ApplyUndoActions",
    internal: Boolean(bundle.internal),
  };
}
