/**
 * Configuration of encrypted documents:
 *  - GRIST_ENCRYPTION_FEATURE_ENABLED: set to "true" to let users create encrypted documents.
 *  - GRIST_ENCRYPTION_PROVIDER: who holds users' keys (see encryptionProviders.ts), with its own
 *    settings:
 *    - "mock", a stand-in with a hardcoded key (GRIST_ENCRYPTION_MOCK_KEY, 64 hex characters, if
 *      set). Provides no security: for tests and development only, and refused when NODE_ENV is
 *      "production" (as in Grist's images).
 *  - GRIST_ENCRYPTION_ALLOWED_WIDGETS: comma-separated URL prefixes of custom widgets that may be
 *    used in encrypted documents (they get to see the document's content). By default, only
 *    widgets served by Grist itself.
 *  - GRIST_ENCRYPTION_MAX_DOC_SIZE_MB: the maximum size of an encrypted document on the server
 *    (its history, snapshots and attachments, all encrypted), for sites whose plan doesn't limit
 *    the size of documents. No limit when unset.
 *
 * The configuration is checked when the server starts (see FlexServer), so that a mistake is
 * reported then, rather than on each page.
 */
import { EncryptionClientConfig } from "app/common/gristUrls";
import { appSettings } from "app/server/lib/AppSettings";
import {
  encryptionProviders, isEncryptionProviderKind, ProviderUser,
} from "app/server/lib/encryption/encryptionProviders";

const ENV_VARS = [
  "GRIST_ENCRYPTION_FEATURE_ENABLED", "GRIST_ENCRYPTION_PROVIDER", "GRIST_ENCRYPTION_MOCK_KEY",
  "GRIST_ENCRYPTION_ALLOWED_WIDGETS", "NODE_ENV",
];

let _cached: { key: string, result: EncryptionClientConfig | undefined } | undefined;

/**
 * The configuration browsers need, or undefined if encrypted documents aren't enabled. Throws if
 * the configuration is invalid.
 */
export function getEncryptionClientConfig(): EncryptionClientConfig | undefined {
  // Only read (and check) the settings again if the environment changed (as in tests).
  const key = ENV_VARS.map(name => process.env[name] ?? "").join("\n");
  if (_cached?.key !== key) {
    _cached = { key, result: readEncryptionConfig() };
  }
  return _cached.result;
}

export function isEncryptionEnabled(): boolean {
  return Boolean(getEncryptionClientConfig());
}

/**
 * How the configured provider identifies a user, to give them keys (null if it can't, or if
 * encrypted documents aren't enabled).
 */
export function encryptionUserIdFor(user: ProviderUser | null | undefined): string | null {
  const config = getEncryptionClientConfig();
  if (!config || !user) { return null; }
  return encryptionProviders[config.provider.kind].userIdFor(user);
}

/** The most an encrypted document may take on the server, in bytes, if limited by configuration. */
export function getMaxEncryptedDocSize(): number | undefined {
  const mb = appSettings.section("encryption").flag("maxDocSizeMb").readInt({
    envVar: "GRIST_ENCRYPTION_MAX_DOC_SIZE_MB",
  });
  return mb ? mb * 1024 * 1024 : undefined;
}

function readEncryptionConfig(): EncryptionClientConfig | undefined {
  const section = appSettings.section("encryption");
  const enabled = section.flag("enabled").readBool({
    envVar: "GRIST_ENCRYPTION_FEATURE_ENABLED", defaultValue: false,
  });
  if (!enabled) { return undefined; }
  const allowedWidgetsSetting = section.flag("allowedWidgets")
    .readString({ envVar: "GRIST_ENCRYPTION_ALLOWED_WIDGETS" });
  const allowedWidgets = (allowedWidgetsSetting || "").split(",").map(s => s.trim()).filter(Boolean);
  for (const prefix of allowedWidgets) {
    if (!/^https?:\/\/[^/]+\//.test(prefix)) {
      throw new Error(`GRIST_ENCRYPTION_ALLOWED_WIDGETS: "${prefix}" must be a URL prefix ending with a path, ` +
        `e.g. "https://widgets.example.com/"`);
    }
  }
  const known = Object.keys(encryptionProviders).join(", ");
  const kind = section.flag("provider").readString({ envVar: "GRIST_ENCRYPTION_PROVIDER" });
  if (!kind) {
    throw new Error(`GRIST_ENCRYPTION_PROVIDER must name who holds users' keys (known: ${known})`);
  }
  if (!isEncryptionProviderKind(kind)) {
    throw new Error(`GRIST_ENCRYPTION_PROVIDER: unknown provider "${kind}" (known: ${known})`);
  }
  return {
    provider: encryptionProviders[kind].readConfig(section),
    ...(allowedWidgets.length > 0 ? { allowedWidgets } : {}),
  };
}
