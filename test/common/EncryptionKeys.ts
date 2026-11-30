import {
  decryptBundle, decryptKeyRecord, decryptSnapshot, DocChangeBundle, encryptBundle, encryptKeyRecord, encryptSnapshot,
  marshalValue, unmarshalValue,
} from "app/common/encryption/EncryptedPayloads";
import {
  base64ToBytes, bytesToBase64, gunzip, gzip, MockKeyVault, utf8Decode, utf8Encode, WrappedKey,
} from "app/common/encryption/EncryptionCrypto";
import {
  DOC_SCOPE, DocKeyInfo, DocKeyRecord, EncryptionKeysResult, KeyHistory, makeColumnScope, makeKeyId, tableTarget,
} from "app/common/encryption/EncryptionTypes";
import { fromKeyRecord, Keyring, MissingKeyError, TamperedKeysError } from "app/common/encryption/Keyring";

import { assert } from "chai";

describe("EncryptionKeys", function() {
  const alice = { vaultUserId: "alice-sub", email: "alice@example.com" };
  const bob = { vaultUserId: "bob-sub", email: "bob@example.com" };

  function toRecord(keyId: string, userId: number, wrap: WrappedKey): DocKeyRecord {
    return { keyId, userId, wrappedKey: bytesToBase64(wrap.wrappedKey), keyVersion: wrap.keyVersion };
  }

  function key(keyId: string, scope: string, actionNum: number, current = true): DocKeyInfo {
    return { keyId, scope, current, rotateOnNextEdit: false, actionNum };
  }

  describe("MockKeyVault", function() {
    it("encrypts with a document key that every recipient can use", async function() {
      const vault = new MockKeyVault();
      const wraps = await vault.createDocumentKey([alice, bob]);
      assert.sameMembers([...wraps.keys()], ["alice-sub", "bob-sub"]);

      const ciphertext = await vault.encrypt(utf8Encode("secret"), wraps.get("alice-sub")!);
      assert.notInclude(utf8Decode(ciphertext), "secret");
      assert.equal(utf8Decode(await vault.decrypt(ciphertext, wraps.get("bob-sub")!)), "secret");
    });

    it("wraps keys only for registered users", async function() {
      const vault = new MockKeyVault({ registeredUsers: id => id !== "bob-sub" });
      assert.deepEqual([...await vault.getRegisteredUsers(["alice-sub", "bob-sub"])], ["alice-sub"]);
      const wraps = await vault.createDocumentKey([alice, bob]);
      assert.deepEqual([...wraps.keys()], ["alice-sub"]);
    });

    it("shares an existing key, and not another one", async function() {
      const vault = new MockKeyVault();
      const aliceWrap = (await vault.createDocumentKey([alice])).get("alice-sub")!;
      const bobWrap = (await vault.shareDocumentKey(aliceWrap, [bob])).get("bob-sub")!;
      const ciphertext = await vault.encrypt(utf8Encode("shared"), aliceWrap);
      assert.equal(utf8Decode(await vault.decrypt(ciphertext, bobWrap)), "shared");

      const otherWrap = (await vault.createDocumentKey([bob])).get("bob-sub")!;
      await assert.isRejected(vault.decrypt(ciphertext, otherWrap));
    });

    it("encrypts data with keys of its own, wrapped with the document key", async function() {
      const vault = new MockKeyVault();
      const wrap = (await vault.createDocumentKey([alice])).get("alice-sub")!;
      const { ciphertext, nestedKey } = await vault.encryptWithNewKey(utf8Encode("file"), wrap);
      assert.equal(utf8Decode(await vault.decryptWithNestedKey(ciphertext, wrap, nestedKey)), "file");
    });

    it("rejects keys it didn't wrap, and keys wrapped with another master key", async function() {
      const vault = new MockKeyVault();
      await assert.isRejected(vault.encrypt(utf8Encode("x"), { wrappedKey: utf8Encode("junk"), keyVersion: 1 }),
        /not a key wrapped by this vault/);
      const otherVault = new MockKeyVault({ keyHex: "00".repeat(32) });
      const wrap = (await otherVault.createDocumentKey([alice])).get("alice-sub")!;
      await assert.isRejected(vault.encrypt(utf8Encode("x"), wrap));
    });
  });

  describe("byte helpers", function() {
    it("convert to base64 and back, for large arrays too", async function() {
      const bytes = new Uint8Array(200000).map((_, i) => i % 251);
      assert.deepEqual(base64ToBytes(bytesToBase64(bytes)), bytes);
      assert.deepEqual(await gunzip(await gzip(bytes)), bytes);
    });

    it("generate identifiers of keys and scopes", function() {
      assert.match(makeKeyId(DOC_SCOPE), /^doc~[0-9a-f]{24}$/);
      assert.match(makeColumnScope(), /^column:[0-9a-f]{18}$/);
      assert.notEqual(makeKeyId(DOC_SCOPE), makeKeyId(DOC_SCOPE));
    });
  });

  describe("Keyring", function() {
    let vault: MockKeyVault;
    let doc1: WrappedKey, doc2: WrappedKey, col1: WrappedKey;
    let result: EncryptionKeysResult;

    beforeEach(async function() {
      vault = new MockKeyVault();
      doc1 = (await vault.createDocumentKey([alice])).get("alice-sub")!;
      doc2 = (await vault.createDocumentKey([alice])).get("alice-sub")!;
      col1 = (await vault.createDocumentKey([alice])).get("alice-sub")!;
      result = {
        keys: [key("doc~1", DOC_SCOPE, 0, false), key("doc~2", DOC_SCOPE, 5), key("col~1", "column:a", 3)],
        myKeys: [toRecord("doc~1", 1, doc1), toRecord("doc~2", 1, doc2)],
        bindings: [{ scope: "column:a", colRef: 7, boundAt: 3, releasedAt: null }],
      };
    });

    it("tells which key to use, then and now", function() {
      const keyring = new Keyring(vault, async () => result, result);
      assert.equal(keyring.currentKeyId(DOC_SCOPE), "doc~2");
      assert.equal(keyring.keyIdAt(DOC_SCOPE, 4), "doc~1");
      assert.equal(keyring.keyIdAt(DOC_SCOPE, 5), "doc~2");
      assert.isNull(keyring.keyIdAt("column:a", 2));
      assert.deepEqual([...keyring.bindingsAt(2)], []);
      assert.deepEqual([...keyring.bindingsAt(3)], [[7, "column:a"]]);
      assert.equal(keyring.currentScopeOf(7), "column:a");
      assert.isTrue(keyring.canUseScope(DOC_SCOPE));
      assert.isFalse(keyring.canUseScope("column:a"));
      assert.isFalse(keyring.canReadAll(3));
      assert.isTrue(keyring.canReadAll(2));
    });

    it("encrypts and decrypts with the keys it holds, and refreshes for the others", async function() {
      let fetches = 0;
      const keyring = new Keyring(vault, async () => { fetches++; return result; }, result);
      const data = await keyring.encryptWithAll(["doc~2", "doc~1"], utf8Encode("both"));
      assert.equal(utf8Decode(await keyring.decryptWithAll(["doc~2", "doc~1"], data)), "both");
      await assert.isRejected(keyring.decrypt("doc~1", await keyring.encrypt("doc~2", utf8Encode("x"))));

      await assert.isRejected(keyring.encrypt("col~1", utf8Encode("x")), MissingKeyError);
      assert.equal(fetches, 1);

      // Once given a copy, it's used.
      result = { ...result, myKeys: [...result.myKeys, toRecord("col~1", 1, col1)] };
      await keyring.encrypt("col~1", utf8Encode("x"));
      assert.equal(fetches, 2);
      assert.isTrue(keyring.canReadAll(3));
    });

    it("only trusts keys members recorded, as they recorded them", async function() {
      const keyring = new Keyring(vault, async () => result, result);
      const history: KeyHistory = {
        keys: [
          { keyId: "doc~1", scope: DOC_SCOPE, actionNum: 0, check: await keyring.makeCheck("doc~1", doc1) },
          // The server gives doc~2 a copy of another key than the one recorded.
          { keyId: "doc~2", scope: DOC_SCOPE, actionNum: 5, check: await keyring.makeCheck("doc~2", doc1) },
        ],
        bindings: [],
      };
      keyring.setHistory(history);
      await keyring.encrypt("doc~1", utf8Encode("x"));
      await assert.isRejected(keyring.encrypt("doc~2", utf8Encode("x")), TamperedKeysError);

      // A key the server says is current, but that members didn't record, isn't used.
      result.keys.push(key("doc~3", DOC_SCOPE, 9));
      result.myKeys.push(toRecord("doc~3", 1, doc2));
      result.keys.find(k => k.keyId === "doc~2")!.current = false;
      await keyring.refresh();
      assert.equal(keyring.currentKeyId(DOC_SCOPE), "doc~2");
      await assert.isRejected(keyring.encrypt("doc~3", utf8Encode("x")), /unknown key doc~3/);

      // The record still says the column is private, whatever the server says.
      keyring.recordKeyChange({ v: 1, actionNum: 3, scope: "column:a", keyId: "col~1", colRef: tableTarget(2) });
      result.bindings = [];
      await keyring.refresh();
      assert.equal(keyring.currentScopeOfTable(2), "column:a");
      assert.deepEqual(keyring.boundTableRefs(), [2]);
    });

    it("starts a record from the server's keys, with checks for the keys held", async function() {
      const keyring = new Keyring(vault, async () => result, result);
      const history = await keyring.initHistory();
      assert.deepEqual(history.keys.map(k => [k.keyId, Boolean(k.check)]),
        [["doc~1", true], ["doc~2", true], ["col~1", false]]);
      assert.deepEqual(history.bindings, result.bindings);
      await keyring.encrypt("doc~2", utf8Encode("x"));
    });

    it("converts key records", function() {
      const wrap = fromKeyRecord(toRecord("doc~1", 1, doc1));
      assert.deepEqual(wrap, doc1);
    });
  });

  describe("EncryptedPayloads", function() {
    let keyring: Keyring;

    beforeEach(async function() {
      const vault = new MockKeyVault();
      const wrap = (await vault.createDocumentKey([alice])).get("alice-sub")!;
      const result: EncryptionKeysResult = {
        keys: [key("doc~1", DOC_SCOPE, 0)], myKeys: [toRecord("doc~1", 1, wrap)], bindings: [],
      };
      keyring = new Keyring(vault, async () => result, result);
    });

    const bundle: DocChangeBundle = {
      v: 1,
      userActions: [["AddRecord", "Table1", null, { A: 1.5 }]],
      stored: [["AddRecord", "Table1", 1, { A: 1.5, B: 2 }]],
      undo: [["RemoveRecord", "Table1", 1]],
      retValues: [1],
      info: { time: 1000, user: "alice@example.com", inst: "", otherId: 0, linkId: 0 },
    };

    it("keeps value types through marshalling", function() {
      const value = { int: 2, float: 2.5, nan: NaN, list: ["a", null, true] };
      assert.deepEqual(unmarshalValue(marshalValue(value)), value);
    });

    it("encrypts and decrypts changes, and rejects malformed ones", async function() {
      const payload = await encryptBundle(keyring, "doc~1", bundle);
      assert.deepEqual(await decryptBundle(keyring, "doc~1", payload), bundle);

      const malformed = { ...bundle, stored: [["AddRecord"]] } as unknown as DocChangeBundle;
      await assert.isRejected(decryptBundle(keyring, "doc~1", await encryptBundle(keyring, "doc~1", malformed)),
        /Malformed encrypted change/);
      const future = { ...bundle, v: 2 } as unknown as DocChangeBundle;
      await assert.isRejected(decryptBundle(keyring, "doc~1", await encryptBundle(keyring, "doc~1", future)),
        /Unsupported/);
    });

    it("encrypts and decrypts snapshots and key records", async function() {
      const snapshot = {
        v: 1 as const, actionNum: 4, tables: { Table1: ["TableData", "Table1", [1], { A: [1.5] }] as any },
      };
      assert.deepEqual(await decryptSnapshot(keyring, "doc~1", await encryptSnapshot(keyring, "doc~1", snapshot)),
        snapshot);

      const record = { v: 1 as const, actionNum: 3, scope: DOC_SCOPE, keyId: "doc~2", check: "abc" };
      assert.deepEqual(await decryptKeyRecord(keyring, "doc~1", await encryptKeyRecord(keyring, "doc~1", record)),
        record);
      await assert.isRejected(decryptKeyRecord(keyring, "doc~1", await keyring.encrypt("doc~1", marshalValue({}))),
        /Malformed key change record/);
    });
  });
});
