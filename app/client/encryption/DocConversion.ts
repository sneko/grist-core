/**
 * Browser side of converting documents to and from end-to-end encryption, and of copying
 * encrypted documents (see app/server/lib/encryption/EncryptionConversion.ts for the server side).
 * Each is done by a member who can read the whole document:
 *  - encryptDocument(): a regular document gets a document key, and its content gets encrypted
 *    with it, for its members who enabled encryption;
 *  - decryptDocument(): an encrypted document becomes a regular one. Its private columns become
 *    columns hidden by access rules from the members who couldn't read them;
 *  - copyDocument(): a new encrypted document gets the content of an encrypted one, under keys of
 *    its own (nothing is private in it: only its creator is a member, at first).
 */
import { Comm } from "app/client/components/Comm";
import { CommRelay, ensureVaultKeys, vaultIdOf } from "app/client/encryption/EncryptedDocSession";
import { getKeyVault } from "app/client/encryption/keyVaults";
import { lockingHere } from "app/client/encryption/lockOverlay";
import { TableDataAction } from "app/common/DocActions";
import { makeAccessRuleActions } from "app/common/encryption/AccessRulesFromPrivacy";
import {
  BlobTable, ColumnPrivacy, MetaContext, MetaRows, sealTables,
} from "app/common/encryption/ColumnPrivacy";
import { encryptSnapshot, marshalValue, unmarshalValue } from "app/common/encryption/EncryptedPayloads";
import { bytesToBase64, gunzip, gzip, IKeyVault } from "app/common/encryption/EncryptionCrypto";
import {
  DOC_SCOPE, DocKeyRecord, EncryptionMember, makeColumnScope, makeKeyId,
} from "app/common/encryption/EncryptionTypes";
import { Keyring } from "app/common/encryption/Keyring";
import { LocalActiveDoc } from "app/common/encryption/LocalActiveDoc";
import { SealedCells } from "app/common/encryption/SealedCells";
import { EncryptionClientConfig } from "app/common/gristUrls";

/** What encrypting a document did, beyond encrypting it. */
export interface EncryptionSummary {
  // How many columns access rules hid from some members, now private.
  privateColumns: number;
  // How many access rules were about something else than reading (dropped).
  droppedRules: number;
  // Members who can't read the document yet (they haven't enabled encryption).
  waitingMembers: string[];
}

/** Reports progress, as a fraction between 0 and 1, and what's being done. */
export type ProgressCallback = (fraction: number, step: string) => void;

interface Tables { [tableId: string]: TableDataAction }
type Member = Omit<EncryptionMember, "keyIds">;

/**
 * Makes sure the user can encrypt documents: known to the encryption service, with keys set up
 * there (asking them to, see ensureVaultKeys()). Returns their vault.
 */
export async function ensureReadyToEncrypt(comm: Comm, docId: string, config: EncryptionClientConfig) {
  const identity: { userId: number, vaultUserId: string | null } =
    await new CommRelay(comm, docId).call("getEncryptionIdentity");
  if (!vaultIdOf(identity)) { throw new Error("Your account is not known to the encryption service"); }
  const vault = await getKeyVault(config, identity.vaultUserId);
  await ensureVaultKeys(vault, "encrypt");
  return vault;
}

/**
 * Encrypts a regular document, by one of its owners (who must be able to read all of it, i.e. with
 * no access rules in it). Its members who enabled encryption get its key; others get it later, as
 * for any encrypted document. The document must be reopened once done.
 */
export async function encryptDocument(comm: Comm, docId: string, userId: number, config: EncryptionClientConfig,
  onProgress: ProgressCallback, prepareVault: (vault: IKeyVault) => Promise<void>): Promise<EncryptionSummary> {
  const relay = new CommRelay(comm, docId);
  const doneLocking = lockingHere(docId, () => relay.call("renewDocLock"));
  comm.useDocConnection(docId);
  try {
    onProgress(0, "start");
    // The user's own encryption setup comes first: nothing is touched until it's there.
    const vaultIdFor = vaultIdOf;
    const identity: { userId: number, vaultUserId: string | null } = await relay.call("getEncryptionIdentity");
    if (!vaultIdFor(identity)) { throw new Error("Your account is not known to the encryption service"); }
    const vault = await getKeyVault(config, identity.vaultUserId);
    await prepareVault(vault);

    const start: {
      size: number, members: Member[],
      columnAudiences: { colRef: number, userIds: number[] }[], droppedRules: number,
    } = await relay.call("beginDocEncryption");
    try {
      // The document key, for members who can get one now.
      const known = start.members.filter(m => vaultIdFor(m));
      const registered = await vault.getRegisteredUsers(known.map(m => vaultIdFor(m)!));
      const recipients = known.filter(m => m.userId === userId || registered.has(vaultIdFor(m)!))
        .map(m => ({ userId: m.userId, vaultUserId: vaultIdFor(m)!, email: m.email, name: m.name }));
      const keyWraps = await vault.createDocumentKey(recipients);
      const keyId = makeKeyId(DOC_SCOPE);
      const wraps: DocKeyRecord[] = recipients.filter(r => keyWraps.has(r.vaultUserId)).map(r => ({
        keyId, userId: r.userId, wrappedKey: bytesToBase64(keyWraps.get(r.vaultUserId)!.wrappedKey),
        keyVersion: keyWraps.get(r.vaultUserId)!.keyVersion,
      }));
      if (!wraps.some(w => w.userId === userId)) {
        throw new Error("The encryption service did not create a key for you");
      }
      // Columns that access rules hid from some members become private to the others (those who
      // can get keys now: others get them later, from an owner).
      const columnKeys: { scope: string, keyId: string, colRef: number, wraps: DocKeyRecord[] }[] = [];
      const missed = new Set<number>();
      for (const audience of start.columnAudiences) {
        const scope = makeColumnScope();
        const columnKeyId = makeKeyId(scope);
        const audienceRecipients = recipients.filter(r => r.userId === userId || audience.userIds.includes(r.userId));
        for (const id of audience.userIds) {
          if (!audienceRecipients.some(r => r.userId === id)) { missed.add(id); }
        }
        const columnWraps = await vault.createDocumentKey(audienceRecipients);
        columnKeys.push({ scope, keyId: columnKeyId, colRef: audience.colRef,
          wraps: audienceRecipients.filter(r => columnWraps.has(r.vaultUserId)).map(r => ({
            keyId: columnKeyId, userId: r.userId, wrappedKey: bytesToBase64(columnWraps.get(r.vaultUserId)!.wrappedKey),
            keyVersion: columnWraps.get(r.vaultUserId)!.keyVersion,
          })) });
      }
      const keyring = new Keyring(vault, () => { throw new Error("No keys to fetch yet"); }, {
        keys: [{ keyId, scope: DOC_SCOPE, current: true, rotateOnNextEdit: false, actionNum: 0 },
          ...columnKeys.map(k => ({ keyId: k.keyId, scope: k.scope, current: true, rotateOnNextEdit: false,
            actionNum: 0 }))],
        myKeys: [...wraps, ...columnKeys.flatMap(k => k.wraps)].filter(w => w.userId === userId),
        bindings: columnKeys.map(k => ({ scope: k.scope, colRef: k.colRef, boundAt: 0, releasedAt: null })),
      });

      onProgress(0.05, "content");
      const data = await relay.receive(start.size, (offset, length) =>
        relay.call("fetchConversionData", offset, length));
      const tables: Tables = unmarshalValue(await gunzip(data)).tables;
      const privacy = ColumnPrivacy.fromMetaTables(tables._grist_Tables, tables._grist_Tables_column,
        keyring.bindingsAt(0));

      onProgress(0.9, "saving");
      // Private values sealed with their columns' keys, as in any snapshot.
      const payload = await sealInitialSnapshot(tables, privacy, keyring, keyId);
      await relay.call("commitDocEncryption", keyId, wraps, await relay.send(payload), columnKeys);
      onProgress(1, "done");
      return {
        privateColumns: columnKeys.length,
        droppedRules: start.droppedRules,
        waitingMembers: start.members.filter(m => missed.has(m.userId) || !recipients.some(r => r.userId === m.userId))
          .map(m => m.name || m.email),
      };
    } catch (e) {
      await relay.call("abortDocConversion").catch(() => {});
      throw e;
    }
  } finally {
    comm.releaseDocConnection(docId);
    doneLocking();
  }
}

/**
 * Makes an encrypted document a regular one, by one of its owners who can read all of it. Columns
 * that were private get access rules hiding them from members who couldn't read them. The
 * document must be reopened once done (every browser that has it open reopens it).
 */
export async function decryptDocument(relay: CommRelay, docId: string, localDoc: LocalActiveDoc,
  keyring: Keyring, onProgress: ProgressCallback): Promise<void> {
  const doneLocking = lockingHere(docId, () => relay.call("renewDocLock"));
  try {
    onProgress(0, "start");
    await relay.call("beginDocDecryption");
    try {
      const members = await relay.listMembers();
      const content = await localDoc.exportPlain(makeAccessRuleActions(localDoc.docData, localDoc.privacy, keyring,
        members));
      const tables = content.tables;

      onProgress(0.9, "saving");
      const payload = await gzip(marshalValue({ tables }));
      await relay.call("commitDocDecryption", content.actionNum, await relay.send(payload));
      onProgress(1, "done");
    } catch (e) {
      await relay.call("abortDocConversion").catch(() => {});
      throw e;
    }
  } finally {
    doneLocking();
  }
}

/**
 * Copies an encrypted document (all of it, readable by the member copying it) into the new
 * encrypted document newDocId, under keys of its own. Columns private in the original are private
 * in the copy too. Members of the copy (as for any copy: those of its workspace) get the keys they
 * held in the original, if they enabled encryption. With `asTemplate`, only its structure is
 * copied, without data or attachments.
 */
export async function copyDocument(comm: Comm, newDocId: string, source: {
  relay: CommRelay, localDoc: LocalActiveDoc, keyring: Keyring, userId: number,
  vaultIdFor: (m: { userId: number, vaultUserId: string | null }) => string | null,
}, options: { asTemplate: boolean }, onProgress: ProgressCallback): Promise<{ waitingMembers: string[] }> {
  onProgress(0, "start");
  const tables = await source.localDoc.exportSnapshotTables();
  if (options.asTemplate) {
    const tableIds = new Set(tables._grist_Tables[3].tableId as string[]);
    for (const tableId of [...tableIds, "_grist_Attachments", "_grist_Cells"]) {
      const table = tables[tableId];
      if (table) { tables[tableId] = ["TableData", tableId, [], mapColumns(table[3], () => [])]; }
    }
  }
  comm.useDocConnection(newDocId);
  const relay = new CommRelay(comm, newDocId);
  try {
    await relay.open();
    const vault = source.keyring.vault;
    // Who can get which keys: members of the copy who held them in the original.
    const originalMembers = await source.relay.listMembers();
    const copyMembers = await relay.listMembers();
    const ready = copyMembers.filter(m => source.vaultIdFor(m));
    const registered = await vault.getRegisteredUsers(ready.map(m => source.vaultIdFor(m)!));
    const holders = (scope: string) => {
      const keyId = source.keyring.currentKey(scope)?.keyId;
      return ready.filter(m => m.userId === source.userId || (registered.has(source.vaultIdFor(m)!) &&
        originalMembers.some(o => o.userId === m.userId && keyId && o.keyIds.includes(keyId))));
    };
    const makeKey = async (scope: string, recipients: EncryptionMember[]) => {
      const keyId = makeKeyId(scope);
      const keyWraps = await vault.createDocumentKey(recipients.map(m => ({
        vaultUserId: source.vaultIdFor(m)!, email: m.email, name: m.name })));
      const wraps = recipients.filter(m => keyWraps.has(source.vaultIdFor(m)!)).map(m => ({
        keyId, userId: m.userId, wrappedKey: bytesToBase64(keyWraps.get(source.vaultIdFor(m)!)!.wrappedKey),
        keyVersion: keyWraps.get(source.vaultIdFor(m)!)!.keyVersion,
      }));
      if (!wraps.some(w => w.userId === source.userId)) {
        throw new Error("The encryption service did not create a key for you");
      }
      return { keyId, wraps };
    };
    const docRecipients = holders(DOC_SCOPE);
    const docKey = await makeKey(DOC_SCOPE, docRecipients);
    const columnKeys: { scope: string, keyId: string, colRef: number, wraps: DocKeyRecord[] }[] = [];
    for (const [colRef, originalScope] of source.keyring.bindingsAt(source.localDoc.head)) {
      const scope = makeColumnScope();
      columnKeys.push({ scope, colRef, ...await makeKey(scope, holders(originalScope)) });
    }
    const keyring = new Keyring(vault, () => relay.getKeys(), {
      keys: [{ keyId: docKey.keyId, scope: DOC_SCOPE, current: true, rotateOnNextEdit: false, actionNum: 0 },
        ...columnKeys.map(k => ({ keyId: k.keyId, scope: k.scope, current: true, rotateOnNextEdit: false,
          actionNum: 0 }))],
      myKeys: [...docKey.wraps, ...columnKeys.flatMap(k => k.wraps)].filter(w => w.userId === source.userId),
      bindings: columnKeys.map(k => ({ scope: k.scope, colRef: k.colRef, boundAt: 0, releasedAt: null })),
    });
    const privacy = ColumnPrivacy.fromMetaTables(tables._grist_Tables, tables._grist_Tables_column,
      keyring.bindingsAt(0));

    onProgress(0.9, "saving");
    const payload = await sealInitialSnapshot(tables, privacy, keyring, docKey.keyId);
    await relay.call("initializeEncryptedDoc",
      { docKey, columnKeys, snapshot: await relay.send(payload) });
    onProgress(1, "done");
    const missing = copyMembers.filter(m => !docRecipients.includes(m));
    return { waitingMembers: missing.map(m => m.name || m.email) };
  } finally {
    await relay.close().catch(() => {});
    comm.releaseDocConnection(newDocId);
  }
}

/**
 * The first snapshot of an encrypted document (see encryptDocument() and copyDocument()):
 * its tables, with private values sealed with their columns' keys, encrypted with the document key.
 */
async function sealInitialSnapshot(tables: Tables, privacy: ColumnPrivacy, keyring: Keyring,
  docKeyId: string): Promise<Uint8Array> {
  const blobs = new BlobTable();
  const ctx: MetaContext = {
    rows: new MetaRows((tableId, rowId, colId) => {
      const table = tables[tableId];
      const index = table ? table[2].indexOf(rowId) : -1;
      return index >= 0 ? table[3][colId]?.[index] : undefined;
    }),
  };
  const sealed = await sealTables(tables, privacy, keyring, 0, blobs, ctx, new SealedCells().makeCarrier(() => "Any"));
  return encryptSnapshot(keyring, docKeyId, {
    v: 1, actionNum: 0, tables: sealed, ...(blobs.blobs.length > 0 ? { blobs: blobs.blobs } : {}),
    keyHistory: await keyring.initHistory(),
  });
}

function mapColumns(columns: Record<string, unknown>, fn: () => any[]) {
  return Object.fromEntries(Object.keys(columns).map(colId => [colId, fn()]));
}
