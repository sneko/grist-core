/**
 * Types shared between the browser and the server for end-to-end encrypted documents.
 */

/** Describes the engine assets served by the server (see app/server/lib/encryption/engineAssets.ts). */
export interface EngineManifest {
  version: string;
  packages: string[];
}
