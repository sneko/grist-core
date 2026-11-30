/**
 * Access to users' encryption keys, for end-to-end encrypted documents, through the provider the
 * server is configured with (GRIST_ENCRYPTION_PROVIDER, see EncryptionProviderConfig in
 * app/common/gristUrls.ts). Each provider gives an IKeyVault (app/common/encryption/EncryptionCrypto.ts),
 * the contract the rest of the encryption code relies on: it mints documents' keys wrapped for each
 * member, shares them with more members, and encrypts and decrypts with them.
 *
 * Adding a provider: its settings in EncryptionProviderConfig, its server side in
 * app/server/lib/encryption/encryptionProviders.ts, and its vault in ./providers, created in makeKeyVault() below.
 */
import { createMockKeyVault } from "app/client/encryption/providers/mock";
import { IKeyVault } from "app/common/encryption/EncryptionCrypto";
import { EncryptionClientConfig, EncryptionProviderConfig } from "app/common/gristUrls";

let _vault: Promise<IKeyVault> | undefined;
let _vaultUserId: string | null | undefined;

/**
 * Returns the vault for the current user, identified to the provider by vaultUserId (which the
 * server computes, see encryptionUserIdFor()).
 */
export function getKeyVault(config: EncryptionClientConfig, vaultUserId: string | null): Promise<IKeyVault> {
  if (_vault && _vaultUserId === vaultUserId) { return _vault; }
  _vaultUserId = vaultUserId;
  const vault = makeKeyVault(config.provider, vaultUserId);
  vault.catch(() => { if (_vault === vault) { _vault = undefined; } });
  _vault = vault;
  return vault;
}

function makeKeyVault(provider: EncryptionProviderConfig, vaultUserId: string | null): Promise<IKeyVault> {
  switch (provider.kind) {
    case "mock": return createMockKeyVault(provider);
    default: {
      // (A provider the server knows but this client doesn't: a mismatch between them.)
      const unknown: never = provider.kind;
      return Promise.reject(new Error(`Unknown encryption provider: ${unknown}`));
    }
  }
}
