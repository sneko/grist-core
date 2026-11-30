/**
 * Opens an encrypted document in this browser, and serves the document methods the rest of the
 * client uses (fetchTable, applyUserActions, ...) from the local data engine.
 *
 * Opening an encrypted document goes as follows:
 *  1. Ask the server (the relay) for the document's latest snapshot, its changes since, its keys
 *     and the current user's copies of them.
 *  2. Make sure the user can decrypt: they need keys with the key provider (otherwise they're
 *     asked to set them up), and a copy of the document key (otherwise they wait for an owner
 *     holding one to give them one). The owner opening a new document creates its key.
 *  3. Start the data engine in a Web Worker, and load the document into it (LocalActiveDoc).
 *  4. Follow changes from other browsers, as the server forwards them.
 */
import { Comm } from "app/client/components/Comm";
import { getKeyVault } from "app/client/encryption/keyVaults";
import { IDocEncryption } from "app/client/encryption/types";
import { WorkerEngine } from "app/client/encryption/WorkerEngine";
import { makeT } from "app/client/lib/localization";
import { reportError, reportMessage } from "app/client/models/errors";
import { bigBasicButton, bigPrimaryButton } from "app/client/ui2018/buttons";
import { cssModalBody, cssModalButtons, cssModalTitle, modal } from "app/client/ui2018/modals";
import { ActiveDocAPI } from "app/common/ActiveDocAPI";
import { CommEncryptedDocAction, CommEncryptedDocKeys } from "app/common/CommTypes";
import { OpenLocalDocResult } from "app/common/DocListAPI";
import { base64ToBytes, bytesToBase64, IKeyVault } from "app/common/encryption/EncryptionCrypto";
import {
  Base64, DOC_SCOPE, ENCRYPTED_PART_BYTES, EncryptedActionRecord, EncryptedDocOpenResult, EncryptedPushResult,
  EncryptedSnapshotRecord, EncryptionKeysResult, EncryptionMember, makeKeyId, NewKeyRequest, PayloadSource,
} from "app/common/encryption/EncryptionTypes";
import { Keyring } from "app/common/encryption/Keyring";
import {
  IEncryptionRelay, InvalidChange, LocalActiveDoc, LocalDocUserAction, NeedsReloadError,
} from "app/common/encryption/LocalActiveDoc";
import { EncryptionClientConfig } from "app/common/gristUrls";
import { pickDocLocale } from "app/common/Locales";
import { User } from "app/common/User";

import { Disposable, dom, Emitter } from "grainjs";

const t = makeT("EncryptedDocSession");

// Keep formulas depending on the current time up to date, as the server does for regular docs.
const UPDATE_CURRENT_TIME_MS = 60 * 60 * 1000;

// docFDs for encrypted documents are made up locally; negative ones never collide with the
// server's.
let _nextDocFD = -1;

/**
 * How the encryption provider identifies a member (needed to give them keys), if it can: the server
 * computes it for the configured provider (see encryptionUserIdFor()).
 */
export function vaultIdOf(m: { vaultUserId: string | null }) {
  return m.vaultUserId;
}

/** The server side of an encrypted document, over the client's websocket connection. */
export class CommRelay implements IEncryptionRelay {
  constructor(private _comm: Comm, private _docId: string) {}

  public open(): Promise<EncryptedDocOpenResult> { return this._call("openEncryptedDoc"); }
  public close(): Promise<void> { return this._call("closeEncryptedDoc"); }
  public fetchActions(afterActionNum: number): Promise<EncryptedActionRecord[]> {
    return this._call("fetchEncryptedActions", afterActionNum);
  }

  public pushAction(baseActionNum: number, keyId: string, payload: Base64): Promise<EncryptedPushResult> {
    return this._call("pushEncryptedAction", baseActionNum, keyId, payload);
  }

  public async saveSnapshot(actionNum: number, keyId: string, payload: Uint8Array, options?: { compact?: boolean }) {
    await this._call("saveEncryptedSnapshot", actionNum, keyId, await this._send(payload), options || {});
  }

  public fetchSnapshot(snapshot: EncryptedSnapshotRecord): Promise<Uint8Array> {
    return this.receive(snapshot.size, (offset, length) =>
      this._call("fetchEncryptedSnapshot", snapshot.actionNum, offset, length));
  }

  public getKeys(): Promise<EncryptionKeysResult> { return this._call("getEncryptionKeys"); }
  public listMembers(): Promise<EncryptionMember[]> { return this._call("listEncryptionMembers"); }
  public async createKey(request: NewKeyRequest,
    snapshot?: { payload: Uint8Array, compact: boolean }): Promise<EncryptedPushResult> {
    return this._call("createEncryptionKey", snapshot ?
      { ...request, snapshot: await this._send(snapshot.payload), compact: snapshot.compact } : request);
  }

  /** Gets a payload of the given size by parts. */
  public async receive(size: number, fetchPart: (offset: number, length: number) => Promise<Base64>) {
    const result = new Uint8Array(size);
    for (let offset = 0; offset < size; offset += ENCRYPTED_PART_BYTES) {
      const part = base64ToBytes(await fetchPart(offset, Math.min(ENCRYPTED_PART_BYTES, size - offset)));
      if (offset + part.length > size) { throw new Error("Invalid content received from the server"); }
      result.set(part, offset);
    }
    return result;
  }

  // A payload as the server takes it: inline if small enough, or uploaded by parts first.
  private async _send(payload: Uint8Array): Promise<PayloadSource> {
    if (payload.length <= ENCRYPTED_PART_BYTES) { return bytesToBase64(payload); }
    const uploadId: string = await this._call("beginEncryptedUpload");
    for (let seq = 0, offset = 0; offset < payload.length; seq++, offset += ENCRYPTED_PART_BYTES) {
      await this._call("appendEncryptedUpload", uploadId, seq,
        bytesToBase64(payload.subarray(offset, offset + ENCRYPTED_PART_BYTES)));
    }
    return { uploadId };
  }

  private _call(method: string, ...args: any[]): Promise<any> {
    return this._comm._makeRequest(null, this._docId, method, this._docId, ...args);
  }
}

export class EncryptedDocSession extends Disposable implements IDocEncryption {
  /**
   * Opens the document, interacting with the user if needed (to set up keys, or to wait for
   * access). Returns the session, and what the rest of the client expects from opening a doc.
   */
  public static async open(comm: Comm, docId: string, config: EncryptionClientConfig,
    options: { isCancelled?: () => boolean } = {},
  ): Promise<{ session: EncryptedDocSession, openResponse: OpenLocalDocResult }> {
    const relay = new CommRelay(comm, docId);
    const cancellation = new Cancellation(options.isCancelled);
    const timings = new OpenTimings(docId);
    // The data engine takes longest to start, and needs nothing from the steps before using it:
    // start it right away.
    const startingEngine = WorkerEngine.create();
    startingEngine.catch(() => {});   // (Reported when awaited below.)
    let engine: WorkerEngine | undefined;
    let session: EncryptedDocSession | undefined;
    try {
      let openResult = await relay.open();
      timings.step("server open");
      cancellation.check();
      const vault = await getKeyVault(config, openResult.user.vaultUserId);
      timings.step("load encryption service");
      while (!await vault.hasKeys()) {
        await promptKeySetup(cancellation);
      }
      timings.step("check keys");

      const keyring = new Keyring(vault, () => relay.getKeys(), openResult);
      while (!keyring.canUseScope(DOC_SCOPE)) {
        cancellation.check();
        if (openResult.keys.length === 0 && openResult.access === "owners" && openResult.user.id) {
          await createDocumentKey(vault, relay, openResult).catch((e) => {
            // Another owner may have set it up at the same time: then wait for them to give
            // us its key, as for any member.
            if (!String(e?.message).includes("already initialized")) { throw e; }
          });
        } else {
          await waitForKey(comm, docId, relay, openResult, cancellation);
        }
        openResult = await relay.open();
        keyring.update(openResult);
      }

      timings.step("get document key");
      engine = await startingEngine;
      timings.step("wait for engine (Pyodide, started first)", engine.startTimings);
      cancellation.check();
      session = new EncryptedDocSession(comm, docId, relay, keyring, engine, openResult);
      await session._open(openResult, step => timings.step(step));
      cancellation.check();
      const openResponse = await session._makeOpenResponse(openResult);
      timings.step("prepare for display");
      session.openTimings = timings.done();
      return { session, openResponse };
    } catch (e) {
      // Don't leave the data engine running, nor the server sending us changes.
      if (session) {
        session.dispose();
      } else {
        startingEngine.then(e => e.terminate()).catch(() => {});
      }
      relay.close().catch(() => {});
      throw e;
    } finally {
      cancellation.dispose();
    }
  }

  public readonly docFD = _nextDocFD--;
  // How long each step of opening the document took (see OpenTimings).
  public openTimings: OpenStepTiming[] = [];
  // Emitted when keys or members change.
  public readonly keysChanged = this.autoDispose(new Emitter());

  private _localDoc: LocalActiveDoc;
  // Changes from others are held back until the document is shown (see resume()).
  private _paused = true;
  private _heldActions: EncryptedActionRecord[] = [];
  private _timer?: ReturnType<typeof setInterval>;

  private constructor(
    private _comm: Comm,
    private _docId: string,
    private _relay: CommRelay,
    private _keyring: Keyring,
    private _engine: WorkerEngine,
    private _openResult: EncryptedDocOpenResult,
  ) {
    super();
    this.onDispose(() => {
      if (this._timer) { clearInterval(this._timer); }
      this._localDoc?.close();
      this._engine.terminate();
      this._comm.stopListening(this._comm, "encryptedDocAction", this._onDocAction);
      this._comm.stopListening(this._comm, "encryptedDocKeys", this._onDocKeys);
      this._comm.stopListening(this._comm, "clientConnect", this._onConnect);
    });
  }

  public get canEdit() { return this._localDoc.canEdit; }
  public get isOwner() { return this._openResult.access === "owners"; }
  public get userId() { return this._openResult.user.id; }
  public get keyring() { return this._keyring; }

  /** Starts delivering changes from others, once the client is ready to receive them. */
  public resume() {
    if (!this._paused) { return; }
    this._paused = false;
    for (const record of this._heldActions.splice(0)) {
      this._track(this._localDoc.receiveAction(record));
    }
    // Catch up on anything that happened while we were loading.
    this._track(this._localDoc.sync());
    if (this.canEdit) {
      // Each member's browser checks, at a time of its own, whether it's time to do it (see
      // LocalActiveDoc.updateCurrentTime(): only one does it each hour).
      this._timer = setInterval(() => this._track(this._localDoc.updateCurrentTime()),
        UPDATE_CURRENT_TIME_MS / 6 + Math.random() * 60 * 1000);
    }
  }

  /** Serves the ActiveDocAPI method `name` for this document. */
  public async callMethod(name: keyof ActiveDocAPI, ...args: any[]): Promise<any> {
    const doc = this._localDoc;
    switch (name) {
      case "fetchTable": return doc.fetchTable(args[0]);
      case "useQuerySet": return doc.useQuerySet(args[0]);
      case "disposeQuerySet": return;
      case "applyUserActions": return doc.applyUserActions(args[0], args[1]);
      case "applyUserActionsById": return doc.applyUserActionsById(args[0], args[1], args[2], args[3]);
      case "findColFromValues": return doc.findColFromValues(args[0], args[1], args[2]);
      case "getFormulaError": return doc.getFormulaError(args[0], args[1], args[2]);
      case "autocomplete": return doc.autocomplete(args[0], args[1], args[2], args[3]);
      case "fetchPythonCode": return doc.fetchPythonCode();
      case "getActionSummaries": return { actions: doc.getActionSummaries(), censored: false };
      case "startBundleUserActions": return doc.startBundleUserActions();
      case "stopBundleUserActions": return doc.stopBundleUserActions();
      case "waitForInitialization": return;
      case "listActiveUserProfiles": return [];
      case "closeDoc": {
        this._localDoc.close();
        await this._relay.close().catch(() => {});
        return;
      }
      case "reloadDoc": {
        window.location.reload();
        return;
      }
      default:
        throw new Error(t("This is not available for end-to-end encrypted documents"));
    }
  }

  private async _open(openResult: EncryptedDocOpenResult, onOpenStep: (step: string) => void) {
    const user = openResult.user;
    this._localDoc = await LocalActiveDoc.open({
      engine: this._engine,
      relay: this._relay,
      keyring: this._keyring,
      engineUser: makeUser(openResult).toJSON(),
      userName: user.email || "",
      canEdit: openResult.access === "owners" || openResult.access === "editors",
      onDocUserAction: action => this._emitDocUserAction(action),
      vaultIdFor: vaultIdOf,
      newDocSettings: (openResult.access === "owners") ? {
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
        locale: pickDocLocale(navigator.languages?.length ? navigator.languages : [navigator.language]),
      } : undefined,
      onInvalidChange: change => this._onInvalidChange(change),
      onOpenStep,
      onRotationFailed: (e) => {
        console.warn("[encryption] Could not replace keys", e);
        reportMessage(t(`Keys couldn't be replaced after a member lost access: it will be tried again on your next change.`), { level: "warning", key: "encryption-rotation-failed" });
      },
      log: (...args) => console.log("[encryption]", ...args),
    }, openResult);
    this._comm.listenTo(this._comm, "encryptedDocAction", this._onDocAction);
    this._comm.listenTo(this._comm, "encryptedDocKeys", this._onDocKeys);
    this._comm.listenTo(this._comm, "clientConnect", this._onConnect);
  }

  private async _makeOpenResponse(openResult: EncryptedDocOpenResult): Promise<OpenLocalDocResult> {
    return {
      docFD: this.docFD,
      clientId: "encrypted",
      doc: await this._localDoc.fetchMetaTables(),
      log: this._localDoc.getRecentMinimalActions(),
      isTimingOn: false,
      user: makeUser(openResult).toUserInfo(),
    };
  }

  private _onDocAction = (message: CommEncryptedDocAction) => {
    if (message.data.docId !== this._docId || this.isDisposed()) { return; }
    if (this._paused) {
      this._heldActions.push(message.data.action);
    } else {
      this._track(this._localDoc.receiveAction(message.data.action));
    }
  };

  private _onDocKeys = (message: CommEncryptedDocKeys) => {
    if (message.data.docId !== this._docId || this.isDisposed()) { return; }
    this._track(this._localDoc.refreshKeys().then(() => this.keysChanged.emit()));
  };

  // After a reconnect, we may have missed changes (and the server may have forgotten we have the
  // document open): fetching changes resubscribes us.
  private _onConnect = () => {
    if (this.isDisposed() || this._paused) { return; }
    this._track(this._localDoc.sync());
  };

  // Background work on the document counts as pending requests (see Comm.trackLocalWork).
  private _track(work: Promise<void>) {
    this._comm.trackLocalWork(work).catch((e) => {
      // Work in progress fails when the document gets closed: that's expected.
      if (this.isDisposed()) { return; }
      if (e instanceof NeedsReloadError) {
        offerReload(e.message);
      } else {
        reportError(e);
      }
    });
  }

  // Changes from others that every browser skips (see LocalActiveDoc): let the user know.
  private _onInvalidChange(change: InvalidChange) {
    console.warn("[encryption] Invalid change", change);
    reportMessage(t("A change by another member couldn't be applied, and was ignored."), { level: "warning" });
  }

  private _emitDocUserAction(action: LocalDocUserAction) {
    this._comm.trigger("docUserAction", {
      type: "docUserAction",
      docFD: this.docFD,
      fromSelf: action.fromSelf,
      data: {
        docActions: action.docActions,
        actionGroup: action.actionGroup,
        docUsage: null,
      },
    });
  }
}

export interface OpenStepTiming { step: string, ms: number }

/**
 * Measures the steps of opening an encrypted document: shown in the browser's performance panel
 * (as "encryption: <step>"), and summed up in the console.
 */
class OpenTimings {
  private _start = performance.now();
  private _last = this._start;
  private _steps: OpenStepTiming[] = [];

  constructor(private _docId: string) {}

  public step(name: string, details: OpenStepTiming[] = []) {
    const now = performance.now();
    this._steps.push({ step: name, ms: Math.round(now - this._last) });
    this._steps.push(...details.map(d => ({ step: `  ${d.step}`, ms: d.ms })));
    try {
      performance.measure(`encryption: ${name}`, { start: this._last, end: now });
    } catch (e) {
      // (Older browsers: the console summary is enough.)
    }
    this._last = now;
  }

  public done(): OpenStepTiming[] {
    const total = Math.round(this._last - this._start);
    console.info(`[encryption] Opened ${this._docId} in ${total} ms:\n` +
      this._steps.map(s => `  ${String(s.ms).padStart(6)} ms  ${s.step}`).join("\n"));
    return [...this._steps, { step: "total", ms: total }];
  }
}

function makeUser(openResult: EncryptedDocOpenResult): User {
  const user = openResult.user;
  return new User({
    Name: user.name,
    Email: user.email,
    Access: openResult.access,
    UserID: user.id,
    UserRef: user.ref,
    SessionID: user.id ? `u${user.id}` : null,
    IsLoggedIn: Boolean(user.id),
    LinkKey: {},
  });
}

/** Creates the key of a new document, for its owner. */
async function createDocumentKey(vault: IKeyVault, relay: CommRelay, openResult: EncryptedDocOpenResult) {
  const user = openResult.user;
  const vaultUserId = user.id ? vaultIdOf({ vaultUserId: user.vaultUserId }) : null;
  if (!user.id || !vaultUserId) { throw new Error(t("Your account is not known to the encryption service")); }
  const wraps = await vault.createDocumentKey([{ vaultUserId, email: user.email || "", name: user.name || "" }]);
  const myKey = wraps.get(vaultUserId);
  if (!myKey) { throw new Error(t("The encryption service did not create a key for you")); }
  await relay.createKey({
    scope: DOC_SCOPE,
    keyId: makeKeyId(DOC_SCOPE),
    baseActionNum: 0,
    wraps: [{ userId: user.id, wrappedKey: bytesToBase64(myKey.wrappedKey), keyVersion: myKey.keyVersion }],
  });
}

/**
 * Lets dialogs shown while opening a document close when opening gets cancelled (e.g. the user
 * navigated away).
 */
class Cancellation {
  public readonly whenCancelled: Promise<never>;
  private _timer?: ReturnType<typeof setInterval>;

  constructor(private _isCancelled?: () => boolean) {
    this.whenCancelled = new Promise<never>((_resolve, reject) => {
      if (!_isCancelled) { return; }
      this._timer = setInterval(() => {
        if (_isCancelled()) { this.dispose(); reject(new Error("Opening cancelled")); }
      }, 300);
    });
    this.whenCancelled.catch(() => {});
  }

  public check() {
    if (this._isCancelled?.()) { throw new Error("Opening cancelled"); }
  }

  public dispose() {
    if (this._timer) { clearInterval(this._timer); }
  }
}

/**
 * Shows a dialog until the user has set up their encryption keys with the key provider (or gives
 * up): once done there, they check again.
 */
function promptKeySetup(cancellation: Cancellation): Promise<void> {
  return new Promise((resolve, reject) => {
    modal((ctl, owner) => {
      cancellation.whenCancelled.catch((e: Error) => {
        if (!owner.isDisposed()) { ctl.close(); }
        reject(e);
      });
      return [
        cssModalTitle(t("Enable encryption")),
        cssModalBody(t("This document is encrypted. You must enable encryption on your account to access it.")),
        cssModalButtons(
          bigPrimaryButton(t("Check again"), dom.on("click", () => { ctl.close(); resolve(); })),
          bigBasicButton(t("Cancel"), dom.on("click", () => {
            ctl.close();
            reject(new Error(t("Encryption keys are required to open this document")));
          })),
        ),
      ];
    }, { noClickAway: true, noEscapeKey: true });
  });
}

/**
 * Shows a dialog explaining that the user has access to the document but no key to read it,
 * until an owner holding the key gives them one (or something else changed, e.g. reconnecting,
 * after which the document gets opened again to check).
 */
function waitForKey(comm: Comm, docId: string, relay: CommRelay, openResult: EncryptedDocOpenResult,
  cancellation: Cancellation): Promise<void> {
  return new Promise((resolve, reject) => {
    modal((ctl, owner) => {
      const done = () => { if (!owner.isDisposed()) { ctl.close(); } resolve(); };
      const onKeys = (message: CommEncryptedDocKeys) => { if (message.data.docId === docId) { done(); } };
      comm.listenTo(comm, "encryptedDocKeys", onKeys);
      comm.listenTo(comm, "clientConnect", done);
      owner.onDispose(() => {
        comm.stopListening(comm, "encryptedDocKeys", onKeys);
        comm.stopListening(comm, "clientConnect", done);
      });
      cancellation.whenCancelled.catch((e: Error) => {
        if (!owner.isDisposed()) { ctl.close(); }
        reject(e);
      });
      // The key may have been given since the document was opened, before we listened.
      relay.getKeys().then((keys) => {
        const current = keys.keys.find(k => k.scope === DOC_SCOPE && k.current);
        if (current && keys.myKeys.some(k => k.keyId === current.keyId)) { done(); }
      }).catch(() => {});
      return [
        cssModalTitle(t("Waiting for access")),
        cssModalBody(openResult.keys.length > 0 ?
          t(`This document is encrypted. You have access to it, but not yet to its key: it will open as soon as an owner opens it and gives you access.`) :
          t("This document is encrypted, and its owner hasn't set it up yet. It will open as soon as they do.")),
        cssModalButtons(
          bigBasicButton(t("Cancel"), dom.on("click", () => {
            ctl.close();
            reject(new Error(t("No access to the key of this encrypted document")));
          })),
        ),
      ];
    }, { noClickAway: true, noEscapeKey: true });
  });
}

function offerReload(message: string) {
  modal(() => [
    cssModalTitle(t("Reload needed")),
    cssModalBody(message),
    cssModalButtons(bigPrimaryButton(t("Reload"), dom.on("click", () => window.location.reload()))),
  ], { noClickAway: true, noEscapeKey: true });
}
