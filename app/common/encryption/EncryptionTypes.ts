/**
 * Types shared between the browser and the server for end-to-end encrypted documents.
 *
 * The server stores and relays only ciphertext. The data engine runs in the browser; each change
 * is computed there, encrypted, and sent to the server, which orders changes (accepting a change
 * only if it was computed on top of the latest one) and forwards them to the other browsers that
 * have the document open. Browsers periodically save an encrypted snapshot of the whole document,
 * so that opening it doesn't require replaying its whole history.
 *
 * Keys. Content is encrypted with keys identified by a keyId, each for a scope:
 *  - "doc": the document key, for the document as a whole. All members hold it.
 *  - "column:<id>": the key of a private column, whose values only some members can read.
 *    Which column a scope protects, and since when, is kept by the server (ScopeBinding), so that
 *    only owners holding the key can make the column public again: the document itself can be
 *    changed by any member holding the document key.
 * A scope's key is replaced ("rotated") after someone who held it lost access to it: its
 * current key is then flagged rotateOnNextEdit, and the next member to edit the document creates
 * a new key for the scope, given to those who still have access. Older keys stay, to read older
 * content. Attachments get a key of their own each, wrapped with the key of the document (or of
 * their private column) at the time they were added; as they never change, they never need a
 * new key.
 *
 * A key management service wraps each key for each member who may use it; members' wrapped
 * copies are what the server stores in the home database.
 */

/** The scope of the document key. Private columns use "column:<id>". */
export const DOC_SCOPE = "doc";

export function isColumnScope(scope: string) {
  return scope.startsWith("column:");
}

/**
 * What a scope makes private, as recorded in its binding (ScopeBinding.colRef, and colRef in key
 * changes): a column, by its row id in _grist_Tables_column, or a whole table (all its columns,
 * including those added later), by minus its row id in _grist_Tables.
 */
export function tableTarget(tableRef: number): number {
  return -tableRef;
}

/** The table a binding target makes private (see tableTarget()), or null for a column. */
export function targetTableRef(target: number): number | null {
  return target < 0 ? -target : null;
}

/** Describes the engine assets served by the server (see app/server/lib/encryption/engineAssets.ts). */
export interface EngineManifest {
  version: string;
  packages: string[];
}

/** Ciphertext travels as base64 strings, so that it fits in the JSON-based Comm protocol. */
export type Base64 = string;

/** A key of the document (without its value, which only members get, wrapped for them). */
export interface DocKeyInfo {
  keyId: string;
  scope: string;
  current: boolean;          // Whether it's the key to use for its scope (vs. one kept for older content).
  rotateOnNextEdit: boolean;
  actionNum: number;         // The entry of the history where it took effect (0 for the first key).
}

/**
 * A private column or table: values of the column colRef (its row id in _grist_Tables_column),
 * or of all the columns of a private table (colRef being then minus the table's row id, see
 * tableTarget()), are protected by the scope's keys, for the entries of the history after boundAt (the entry that
 * created the scope's first key) and before releasedAt (when the column was made public again).
 */
export interface ScopeBinding {
  scope: string;
  colRef: number;
  boundAt: number;
  releasedAt: number | null;
}

/**
 * What members recorded of the document's keys and private columns, as opposed to what the server
 * says (which a malicious server could change, e.g. to make a private column public, or to get
 * members to use a key it made). It's kept within the encrypted document (in snapshots, and in
 * the history's key entries, see KeyChangeRecord), which the server can't forge: browsers trust
 * only keys recorded there, take the latest one of each scope as current, and treat a column as
 * private if either the server or this record says so.
 */
export interface KeyHistory {
  keys: KeyHistoryEntry[];
  bindings: ScopeBinding[];
}

export interface KeyHistoryEntry {
  keyId: string;
  scope: string;
  actionNum: number;
  // The keyId, encrypted with the key itself by its creator: members check that the copy the
  // server gives them is of that key (and not of another one with the same id).
  check?: Base64;
}

/**
 * Recorded with each key entry of the history, by the member making the change, encrypted with the
 * document key current before it (see KeyHistory).
 */
export interface KeyChangeRecord {
  v: 1;
  actionNum: number;
  scope: string;
  keyId: string;          // The new key, or the current key of the scope made public.
  check?: Base64;         // For a new key (see KeyHistoryEntry).
  colRef?: number;        // For the first key of a column scope: the column or table made private (see tableTarget()).
  release?: boolean;      // For a column made public again.
}

/** A member's copy of a key, wrapped for them by the encryption service. */
export interface DocKeyRecord {
  keyId: string;
  userId: number;
  wrappedKey: Base64;
  keyVersion: number;   // The version of the member's encryption key the wrap was made against.
}

/** The keys of a document, and the caller's copies of them. */
export interface EncryptionKeysResult {
  keys: DocKeyInfo[];
  myKeys: DocKeyRecord[];
  bindings: ScopeBinding[];
}

/** Generates a random identifier for a new key. */
export function makeKeyId(scope: string): string {
  const random = Array.from(crypto.getRandomValues(new Uint8Array(12)), b => b.toString(16).padStart(2, "0")).join("");
  return `${scope}~${random}`;
}

/** Generates a random identifier for a new private-columns scope. */
export function makeColumnScope(): string {
  const random = Array.from(crypto.getRandomValues(new Uint8Array(9)), b => b.toString(16).padStart(2, "0")).join("");
  return `column:${random}`;
}
