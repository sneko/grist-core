/**
 * What the rest of the client can do with an encrypted document's keys (implemented by
 * EncryptedDocSession, and exposed as DocComm.encryption). Kept apart so that UI code can use it
 * without loading the encryption code, which only encrypted documents load.
 */
import { EncryptedSnapshotInfo, EncryptionMember } from "app/common/encryption/EncryptionTypes";

import { Emitter } from "grainjs";

/**
 * Who got access to a key, and who couldn't yet: members who haven't enabled encryption (set up
 * their keys with the key provider) can't be given any.
 */
export interface KeyGrantResult {
  granted: EncryptionMember[];
  notReady: EncryptionMember[];
}

export interface IDocEncryption {
  readonly isOwner: boolean;
  readonly canEdit: boolean;
  readonly userId: number | null;
  // Emitted when keys or members change, or which columns are private.
  readonly keysChanged: Emitter;
  /** Whether the user can read all of the document (needed to decrypt or copy it). */
  readonly canReadAll: boolean;
  /** The scopes whose keys are needed to read a column (empty if anyone can). */
  columnScopes(tableId: string, colId: string): string[];
  /** The scope of a private column (not counting formulas reading other private columns). */
  columnOwnScope(colRef: number): string | null;
  /** Whether the user holds the current key of a scope. */
  canReadScope(scope: string): boolean;
  /** Why the user can't change values of a data column (see ColumnPrivacy.whyCantEditValues()). */
  whyCantEditValues(tableId: string, colId: string): "noAccess" | "usedByFrozen" | null;
  listMembers(): Promise<EncryptionMember[]>;
  getPendingMembers(): Promise<EncryptionMember[]>;
  /** Gives the document's keys to members who can't read it yet, except `known` ones (by user id). */
  grantPendingKeys(known?: Set<number>): Promise<KeyGrantResult>;
  /** Before members are made owners: gives them the keys of all private tables and columns. */
  prepareOwners(emails: string[]): Promise<void>;
  getPendingEncryption(): Promise<Map<string, { canAccept: boolean }>>;
  acceptMember(email: string): Promise<void>;
  setReviewMembers(review: () => void): void;
  /** Opens the sharing dialog (see setReviewMembers()). */
  reviewMembers(): void;
  makeColumnPrivate(colRef: number, userIds: number[]): Promise<KeyGrantResult>;
  makeColumnPublic(colRef: number): Promise<void>;
  makeTablePrivate(tableRef: number, userIds: number[]): Promise<KeyGrantResult>;
  makeTablePublic(tableRef: number): Promise<void>;
  tableScope(tableRef: number): string | null;
  getScopeAudience(scope: string): Promise<EncryptionMember[]>;
  setScopeAudience(scope: string, userIds: number[]): Promise<KeyGrantResult>;

  /** The versions the document can be restored to, newest first. */
  listSnapshots(): Promise<(EncryptedSnapshotInfo & { userName: string })[]>;
  /** Restores a version of the document (by an owner who can read all of it). Reloads the page. */
  restoreSnapshot(actionNum: number): Promise<void>;
  /** Makes the document a regular one (by an owner who can read all of it). */
  decryptDocument(onProgress: (fraction: number, step: string) => void): Promise<void>;
  /** Copies the document into a new encrypted document. */
  copyTo(newDocId: string, options: { asTemplate: boolean },
    onProgress: (fraction: number, step: string) => void): Promise<{ waitingMembers: string[] }>;
}
