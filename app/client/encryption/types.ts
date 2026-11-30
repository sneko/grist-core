/**
 * What the rest of the client can do with an encrypted document's keys (implemented by
 * EncryptedDocSession, and exposed as DocComm.encryption). Kept apart so that UI code can use it
 * without loading the encryption code, which only encrypted documents load.
 */
import { Emitter } from "grainjs";

export interface IDocEncryption {
  readonly isOwner: boolean;
  readonly canEdit: boolean;
  readonly userId: number | null;
  // Emitted when keys or members change.
  readonly keysChanged: Emitter;
}
