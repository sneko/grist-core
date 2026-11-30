# Encrypted documents

Encrypted documents are end-to-end encrypted: the server stores and relays them, but only ever sees ciphertext. Users' keys are held by a key provider, outside of Grist's server. See "Key providers" below for what a provider does, and how to add one.

## Configuration

| Variable | Meaning |
|---|---|
| `GRIST_ENCRYPTION_FEATURE_ENABLED` | `true` lets users create encrypted documents ("Add new" › "Create encrypted document"). |
| `GRIST_ENCRYPTION_PROVIDER` | The key provider (see "Key providers"), required when encrypted documents are enabled. Each has its settings below. |
| `GRIST_ENCRYPTION_MOCK_KEY` | `mock`: the hardcoded key (64 hex characters; a default is used otherwise). The `mock` provider is a stand-in using it for everyone. **No security at all: for tests and development only**, refused when `NODE_ENV=production` (as in Grist's images). |
| `GRIST_ENCRYPTION_ALLOWED_WIDGETS` | Comma-separated URL prefixes of custom widgets allowed in encrypted documents (e.g. `https://widgets.example.com/`), besides those Grist serves itself. Widgets see the content of the documents they're in. |
| `GRIST_ENCRYPTION_MAX_DOC_SIZE_MB` | The maximum size of an encrypted document on the server (its history, snapshots and attachments, all encrypted), for sites whose plan doesn't limit the size of documents. No limit when unset. When the plan sets limits, its data and attachments limits apply together, since the server can't tell them apart. |

The configuration is checked on startup: mistakes stop the server rather than break pages.

A document is encrypted from its creation (`options.encryption = {version: 1}`): this option can't be changed afterwards through the API.

## Key providers

A provider holds users' keys and does the cryptography with them; Grist stores and relays what it wraps. The rest of the encryption code (collaboration, key replacement...) only relies on its contract, so a provider can be replaced without touching it.

**The contract** is `IKeyVault` (`app/common/encryption/EncryptionCrypto.ts`), in the browser:

- `hasKeys()`: whether the user can use encryption on this device;
- `getRegisteredUsers(ids)`: which members can be given keys (those who set up encryption);
- `createDocumentKey(recipients)` / `shareDocumentKey(myKey, recipients)`: a new document key, or the caller's copy of an existing one, wrapped for each recipient (opaque bytes and a key version, stored by the server in `doc_encryption_key_wraps`, and handed back to that member only);
- `encrypt(data, myKey)` / `decrypt(data, myKey)`: with the caller's copy of a key;
- `encryptWithNewKey()` / `decryptWithNestedKey()`: data with a key of its own, wrapped with the document's (for files, which never change).

The server needs little of a provider (`app/server/lib/encryption/encryptionProviders.ts`): its settings, read and checked at startup and handed to browsers, and how it identifies a Grist user (`userIdFor()`, the `vaultUserId` browsers wrap keys for).

**Adding a provider**: its settings in `EncryptionProviderConfig` (`app/common/gristUrls.ts`), its server side in `encryptionProviders.ts`, its vault in `app/client/encryption/providers/` (created in `makeKeyVault()`, `app/client/encryption/keyVaults.ts`), each with its tests. The end-to-end tests run with the `mock` one.

**The providers:**

- `mock`: a stand-in, with one hardcoded key for everyone, for tests and development.

## Architecture

```
 Browser (each member)                                     Server
 ┌───────────────────────────────────────────┐             ┌────────────────────────────────┐
 │ GristDoc UI ── EncryptedDocComm           │             │ EncryptionRelay (Comm methods) │
 │                       │                   │  ciphertext │   - checks document access     │
 │              EncryptedDocSession ─────────┼────────────►│   - numbers changes linearly   │
 │                       │                   │◄────────────┤   - broadcasts to members      │
 │                LocalActiveDoc             │             │ EncryptedDocStorage            │
 │                (applies changes)          │             │   (the doc's .grist file)      │
 │          ┌────────────┴─────┐             │             │ EncryptionStore (home DB:      │
 │    WorkerEngine          Keyring ─ vault  │             │   keys, wrapped keys)          │
 │    (Web Worker: Pyodide,                  │             └────────────────────────────────┘
 │     the data engine)                      │
 └───────────────────────────────────────────┘
```

- **The data engine runs in the browser.** The same Python engine as on the server, in Pyodide, in a Web Worker (`app/client/encryption/engineWorker.ts`), driven through `sandbox/grist/direct_sandbox.py`. Its files are served by the server under `/encryption-engine/` with immutable, versioned URLs, so browsers cache them. The encryption code and the engine are only loaded for encrypted documents (the `loadEncryption` chunk), except for a few small modules the rest of the client uses (the custom widgets policy, the guard of the REST API).
- **Starting the engine** is most of opening a document: Grist reloads the page for each document, so it starts every time. It starts first, alongside the other steps. The first time, once its modules are imported, a memory snapshot of Pyodide is saved in the browser's cache storage (about 45 MB, one per engine version); later starts restore it instead (~0.25 s instead of ~1.2 s). Files aren't part of a snapshot, so the packages and Grist's code are installed again; compiled extensions are dropped for their pure-Python fallbacks (a snapshot can't hold them). The console shows how long each step of opening took (`[encryption] Opened …`).
- **Changes** are the doc actions computed by the author's engine, encrypted, and appended to a linear log numbered by the server. A push based on an outdated head is refused; the browser then applies the changes it missed and computes its change again (`LocalActiveDoc`). Other browsers apply changes *exactly* (`apply_doc_actions_exactly`): they don't recompute formulas whose values came with the change, so formulas like `NOW()` or `RANDBETWEEN()` are the same everywhere. Likewise, when a document is opened, formulas are evaluated (for the engine to learn their dependencies), but the loaded values are kept (`calculate_exactly`).
- **Snapshots** of all tables are saved every 50 changes, encrypted, and after key changes. A browser opens a document from the latest snapshot and the changes after it. If it misses changes the server no longer has, it offers to reload. The server keeps the 5 latest snapshots, with the changes since the oldest. Snapshots bigger than 8MB travel by parts.
- **Storage**: the encrypted log and snapshots are in the document's own `.grist` file (`_gristsys_Encrypted*` tables), so backups and the storage manager handle them as usual. Keys, wrapped for each member, are in the home database (`doc_encryption_keys`, `doc_encryption_key_wraps`). Only members holding the document key can push changes and snapshots, and documents can't grow beyond the size their plan (or `GRIST_ENCRYPTION_MAX_DOC_SIZE_MB`) allows.

## Keys

- **The document key** (scope `doc`) encrypts changes and snapshots. The owner creating the document creates it, when first opening the document. Members without a copy of it wait for a member holding it to give them one.
- **Replacing keys**: when someone loses access to a key (removed from the document), the key is flagged `rotate_on_next_edit`. The next change by a member holding it creates a new key, given to the remaining holders, and saves a snapshot under it. The server only accepts changes under the current document key, and key changes are records in the log, so concurrent browsers switch to the new key in order: a change made meanwhile with the old key is refused, and its author makes it again on top of the key change, with the new key (or fails, without retrying, if they lost access to it). Changes to sharing that would leave nobody holding the document key with access to the document are refused (removing members from it, its workspace or its site, or moving it): keys can only be given out by members holding them, so its content could never be read again.
- **Key changes come with their snapshot.** Replacing a key saves the document under the new key along with the key change, in one step (`NewKeyRequest.snapshot`): the entry in the history and the snapshot are written in the document's file, in a transaction committed only once the home database recorded the key. If writing the file fails after that, opening the document undoes key changes the history doesn't have (`dropChangesAfter`).

## What members record

What the server says about keys, browsers check against what members recorded, inside the encrypted document (`KeyHistory`): the snapshots carry it, and each key entry of the history carries the record of its change (`KeyChangeRecord`), made by the member who made it and encrypted with the document key current before it (the server can't forge it). Browsers:

- only use keys recorded (`TamperedKeysError` otherwise), and take the latest recorded key of each scope as current, whatever the server says (it can't get members to use a key of its own, nor an older one a former member holds);
- check that their copy of each key is of the key recorded (a check value, encrypted with the key by its creator), so the server can't give them another key under the same id;
- refuse key entries without a valid record (the document can't be used then).

Documents from before such records start one from what the server says, when first opened.

## What the browsers check

The server can't check changes, since it can't read them, and any member holding the document key can make one, e.g. with a modified client. So browsers check what they receive:

- **Changes must be shaped as changes, and apply**: others are skipped by every browser (they all reach the same conclusion: it depends only on the history), and the user is told.
- **The author of a change** shown in the history is the one the server recorded.

## Unavailable for encrypted documents

Anything needing the server to read the data is hidden or refused (the client's REST API object refuses, for these documents, any call sending or fetching their data, whatever the code path):

- REST API data access, webhooks, triggers and automations, the AI assistant, access rules, public sharing, and forks;
- server-side downloads, exports and imports, and attachments;
- forms;
- external attachment storage, and the data engine settings;
- custom widgets other than those Grist serves itself and those allowed by `GRIST_ENCRYPTION_ALLOWED_WIDGETS` (they see the content);
- error reports sent to the server don't include details (they may contain content).

What works differently:

- "On-demand" tables work, but are loaded like others (the data engine is in the browser).
- Notifications of changes can only say that the document changed, and who changed it. Editions with notifications implement `notifySubscribersOfEncryptedChange` for that (core has none).

## Limitations

- The server is trusted to say who the members are: a server adding an account of its own as a member would get keys given to it. It can't change which keys exist (see "What members record"). It could serve an older snapshot (with older records), as any storage could.
- Volatile formulas (`NOW()`, `TODAY()`...) aren't refreshed when a document is opened, only when something they depend on changes.

## Tests

- `sandbox/grist/test_direct_sandbox.py`: the engine bridge and the formula lockdown.
- `test/server/lib/encryption/PyodideEngine.ts`: the engine in Pyodide.
- `test/common/EncryptionKeys.ts`: the keys, the mock provider, and what gets encrypted.
- `test/server/lib/encryption/LocalActiveDoc.ts`: collaboration (including the ordering of concurrent changes, changes arriving out of order, lost answers), key replacement while members edit, snapshots, changes from modified clients, and snapshots saved with key changes, against an in-memory relay.
- `test/server/lib/encryption/EncryptionRelay.ts`: the server side, its configuration, access checks, storage, transfers by parts, size limits, and key changes with their snapshot (and undoing them if they didn't make it to the history).
- `test/client/encryption/widgetPolicy.ts`: which custom widgets encrypted documents may use.
- `test/nbrowser/EncryptedDocuments.ts`: end to end in the browser (with the `mock` provider).
