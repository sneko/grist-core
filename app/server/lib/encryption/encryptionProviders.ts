/**
 * The providers of users' encryption keys, as the server knows them (see EncryptionProviderConfig
 * in app/common/gristUrls.ts).
 *
 * The server never holds keys: it stores documents' keys only as the provider wrapped them for each
 * member, and relays ciphertext. What it needs from a provider is little:
 *  - its settings, read and checked when the server starts, then handed to browsers;
 *  - how the provider knows a Grist user (`userIdFor`), which browsers use to give them keys.
 *
 * Adding a provider: an entry here, its settings in EncryptionProviderConfig, and its key vault in
 * the browser, each tested.
 */
import { EncryptionProviderConfig } from "app/common/gristUrls";
import { UserOptions } from "app/common/UserAPI";
import { AppSettings } from "app/server/lib/AppSettings";
import log from "app/server/lib/log";

/** The user record the server knows, as far as identifying them to a provider goes. */
export interface ProviderUser {
  id: number;
  options?: UserOptions | null;
}

export interface ServerEncryptionProvider {
  /**
   * Reads and checks the provider's settings (in GRIST_ENCRYPTION_* variables, or the "encryption"
   * section of the settings). Throws when they're missing or wrong.
   */
  readConfig(section: AppSettings): EncryptionProviderConfig;
  /**
   * How the provider identifies a user: the id under which it knows their keys. Null when the
   * provider can't know them (yet), e.g. a user who never signed in the way it requires.
   */
  userIdFor(user: ProviderUser): string | null;
}

let _warnedAboutMock = false;

export const encryptionProviders: Record<EncryptionProviderConfig["kind"], ServerEncryptionProvider> = {
  /**
   * A stand-in with a hardcoded key: it exercises the whole flow (document keys, column keys,
   * rotation) but protects nothing. Refused in production. Users are known by their OIDC subject
   * when they have one, else by their Grist id, so that any sign-in works in tests.
   */
  mock: {
    readConfig(section) {
      if (process.env.NODE_ENV === "production") {
        throw new Error("The \"mock\" encryption provider provides no security, and can't be used in " +
          "production (NODE_ENV=production)");
      }
      if (!_warnedAboutMock) {
        _warnedAboutMock = true;
        log.warn("Encrypted documents use the \"mock\" encryption provider: a hardcoded key, NOT secure (tests only)");
      }
      const key = section.section("mock").flag("key").readString({ envVar: "GRIST_ENCRYPTION_MOCK_KEY" });
      if (key && !/^[0-9a-fA-F]{64}$/.test(key)) {
        throw new Error("GRIST_ENCRYPTION_MOCK_KEY must be 64 hex characters");
      }
      return { kind: "mock", ...(key ? { key } : {}) };
    },
    userIdFor(user) {
      return user.options?.authSubject ?? `grist-user-${user.id}`;
    },
  },
};

export function isEncryptionProviderKind(kind: string): kind is EncryptionProviderConfig["kind"] {
  return Object.prototype.hasOwnProperty.call(encryptionProviders, kind);
}
