/**
 * Tests the browser-side logic of encrypted documents: several "browsers", each with its own data
 * engine, editing one document through a relay that only ever sees ciphertext. Covers
 * collaboration, the ordering of changes, and key replacement.
 */
import { TableDataAction } from "app/common/DocActions";
import { decryptBundle, decryptSnapshot, encryptBundle } from "app/common/encryption/EncryptedPayloads";
import { base64ToBytes, bytesToBase64, MockKeyVault } from "app/common/encryption/EncryptionCrypto";
import { DOC_SCOPE, makeKeyId } from "app/common/encryption/EncryptionTypes";
import { fromKeyRecord, Keyring, MissingKeyError } from "app/common/encryption/Keyring";
import { InvalidChange, LocalActiveDoc, LocalDocUserAction } from "app/common/encryption/LocalActiveDoc";
import { User } from "app/common/User";
import { createNodePyodideEngine } from "app/server/lib/encryption/NodePyodideEngine";
import { MemoryMember, MemoryRelay, RelayClient } from "test/server/lib/encryption/MemoryRelay";

import { assert } from "chai";
import * as sinon from "sinon";

describe("encryption/LocalActiveDoc", function() {
  this.timeout(120000);

  const vault = new MockKeyVault();
  const vaultIdFor = (m: { userId: number }) => `user-${m.userId}`;
  const recipient = (m: MemoryMember) => ({ vaultUserId: vaultIdFor(m), email: m.email, name: m.name });

  const alice: MemoryMember = { userId: 1, email: "alice@example.com", name: "Alice", access: "owners" };
  const bob: MemoryMember = { userId: 2, email: "bob@example.com", name: "Bob", access: "editors" };
  const carol: MemoryMember = { userId: 3, email: "carol@example.com", name: "Carol", access: "editors" };
  const dave: MemoryMember = { userId: 4, email: "dave@example.com", name: "Dave", access: "viewers" };

  interface Participant {
    member: MemoryMember;
    doc: LocalActiveDoc;
    client: RelayClient;
    received: LocalDocUserAction[];
    skipped: InvalidChange[];
    rotationFailures: Error[];
  }

  async function join(relay: MemoryRelay, member: MemoryMember, options: {
    create?: boolean, snapshotEvery?: number,
  } = {}): Promise<Participant> {
    const client = relay.connect(member.userId);
    const received: LocalDocUserAction[] = [];
    const skipped: InvalidChange[] = [];
    const rotationFailures: Error[] = [];
    const keyring = new Keyring(vault, () => client.getKeys(), relay.getKeys(member.userId));
    const doc = await LocalActiveDoc.open({
      engine: await createNodePyodideEngine(),
      relay: client,
      keyring,
      engineUser: new User({ Name: member.name, Email: member.email, Access: member.access, UserID: member.userId })
        .toJSON(),
      userName: member.email,
      canEdit: member.access !== "viewers",
      onDocUserAction: action => received.push(action),
      onInvalidChange: change => skipped.push(change),
      onRotationFailed: e => rotationFailures.push(e),
      vaultIdFor,
      snapshotEvery: options.snapshotEvery,
      // (Set DEBUG_ENCRYPTION to see what each browser does.)
      log: process.env.DEBUG_ENCRYPTION ? (...args) => console.log(`[${member.name}]`, ...args) : undefined,
      newDocSettings: options.create ? { timezone: "Europe/Paris", locale: "fr-FR" } : undefined,
    }, relay.open(member.userId));
    client.doc = doc;
    return { member, doc, client, received, skipped, rotationFailures };
  }

  function leave(relay: MemoryRelay, p: Participant) {
    relay.disconnect(p.client);
    p.doc.close();
  }

  /** Sets up a new document: its first key, for its owner. */
  async function newRelay(...others: MemoryMember[]) {
    const relay = new MemoryRelay();
    for (const m of [alice, ...others]) { relay.addMember(m); }
    const wrap = (await vault.createDocumentKey([recipient(alice)])).get(vaultIdFor(alice))!;
    relay.createKey(relay.connect(alice.userId), {
      scope: DOC_SCOPE, keyId: makeKeyId(DOC_SCOPE), baseActionNum: 0,
      wraps: [{ userId: alice.userId, wrappedKey: bytesToBase64(wrap.wrappedKey), keyVersion: 1 }],
    });
    return relay;
  }

  /** Gives members all the keys of a scope (as an owner holding them would). */
  async function giveKeys(relay: MemoryRelay, scope: string, ...members: MemoryMember[]) {
    for (const key of relay.keys.filter(k => k.scope === scope)) {
      const holderWrap = relay.wraps.find(w => w.keyId === key.keyId)!;
      const wraps = await vault.shareDocumentKey(fromKeyRecord(holderWrap), members.map(recipient));
      relay.share(members.map(m => ({
        keyId: key.keyId, userId: m.userId, keyVersion: 1,
        wrappedKey: bytesToBase64(wraps.get(vaultIdFor(m))!.wrappedKey),
      })));
    }
  }

  /** A copy of each of the given keys, as someone holding them could get. */
  function anyWraps(relay: MemoryRelay, keyIds: string[]) {
    return keyIds.map(keyId => ({ ...relay.wraps.find(w => w.keyId === keyId)!, userId: 99 }));
  }

  async function tableValues(p: Participant, tableId: string): Promise<TableDataAction> {
    return (await p.doc.fetchTable(tableId)).tableData;
  }

  /** Everything the server has, decrypted with only the document keys (as any member could). */
  async function readableWithDocKey(relay: MemoryRelay): Promise<string> {
    const keyring = new Keyring(vault, async () => ({ keys: relay.keys, myKeys: [], bindings: [] }), {
      keys: relay.keys,
      bindings: [],
      myKeys: anyWraps(relay, relay.keys.filter(k => k.scope === DOC_SCOPE).map(k => k.keyId)),
    });
    const parts: unknown[] = [];
    for (const record of relay.actions.filter(a => a.kind === "change")) {
      parts.push(await decryptBundle(keyring, record.keyId, base64ToBytes(record.payload)));
    }
    for (const snapshot of relay.snapshots) {
      parts.push(await decryptSnapshot(keyring, snapshot.keyId, base64ToBytes(snapshot.payload)));
    }
    // (Without what's still encrypted, as random base64 text may contain what tests look for.)
    return JSON.stringify(parts).replace(/"(data|check|wrappedKey)":"[^"]*"/g, "");
  }

  function allPayloads(relay: MemoryRelay) {
    return [...relay.actions, ...relay.snapshots].map(r => Buffer.from(r.payload, "base64").toString("latin1"))
      .join("\n");
  }

  describe("collaboration", function() {
    let relay: MemoryRelay;
    let a: Participant;
    let b: Participant;

    before(async function() {
      relay = await newRelay(bob, dave);
      a = await join(relay, alice, { create: true, snapshotEvery: 5 });
      await giveKeys(relay, DOC_SCOPE, bob, dave);
      b = await join(relay, bob, { snapshotEvery: 5 });
    });

    after(function() {
      leave(relay, a);
      leave(relay, b);
    });

    it("creates a new document like a regular one", async function() {
      assert.lengthOf(relay.snapshots, 1);
      assert.equal(relay.snapshots[0].actionNum, 0);
      assert.equal(relay.head, 0);
      const meta = await b.doc.fetchMetaTables();
      assert.deepEqual(meta._grist_Tables[3].tableId, ["Table1"]);
      const docInfo = meta._grist_DocInfo[3];
      assert.equal(docInfo.timezone[0], "Europe/Paris");
      assert.deepEqual(JSON.parse(docInfo.documentSettings[0] as string), { locale: "fr-FR", engine: "python3" });
    });

    it("shares changes between browsers", async function() {
      const res = await a.doc.applyUserActions([
        ["AddTable", "Participants", [
          { id: "FirstName", type: "Text", isFormula: false },
          { id: "Age", type: "Int", isFormula: false },
          { id: "Greeting", type: "Text", isFormula: true, formula: "'Bonjour ' + $FirstName" },
        ]],
        ["BulkAddRecord", "Participants", [null, null], { FirstName: ["Zoé", "Marc"], Age: [31, 45] }],
      ]);
      assert.equal(res.actionNum, 1);
      assert.match(res.actionHash!, /^[0-9a-f]{64}$/);
      assert.deepEqual(res.retValues[1], [1, 2]);
      assert.lengthOf(a.received, 1);
      assert.isTrue(a.received[0].fromSelf);
      assert.equal(a.received[0].actionGroup.user, "alice@example.com");

      await b.doc.sync();
      assert.lengthOf(b.received, 1);
      assert.isFalse(b.received[0].fromSelf);
      assert.equal(b.received[0].actionGroup.actionHash, res.actionHash);
      const table = await tableValues(b, "Participants");
      assert.deepEqual(table[3].Greeting, ["Bonjour Zoé", "Bonjour Marc"]);
      assert.deepEqual(table, await tableValues(a, "Participants"));
    });

    it("only ever sends ciphertext to the server", async function() {
      const everything = allPayloads(relay);
      for (const plaintext of ["Participants", "FirstName", "Zoé", "Marc", "Bonjour", "Table1", "alice@example.com"]) {
        assert.notInclude(everything, plaintext);
      }
    });

    it("reconciles changes made at the same time", async function() {
      relay.holdBroadcasts = true;
      const aliceRes = await a.doc.applyUserActions([["UpdateRecord", "Participants", 1, { Age: 32 }]]);
      const bobRes = await b.doc.applyUserActions([
        ["AddRecord", "Participants", null, { FirstName: "Inès", Age: 27 }],
      ]);
      await relay.releaseBroadcasts();
      await a.doc.sync();
      await b.doc.sync();
      assert.isAtLeast(relay.pushes.refused, 1);
      assert.equal(aliceRes.actionNum, 2);
      assert.equal(bobRes.actionNum, 3);
      assert.deepEqual(bobRes.retValues, [3]);
      const table = await tableValues(a, "Participants");
      assert.deepEqual(table[3].FirstName, ["Zoé", "Marc", "Inès"]);
      assert.deepEqual(table[3].Age, [32, 45, 27]);
      assert.deepEqual(await tableValues(b, "Participants"), table);
      assert.deepEqual(b.received.map(r => [r.actionGroup.actionNum, r.fromSelf]),
        [[1, false], [2, false], [3, true]]);
    });

    it("keeps formulas with random or time-dependent results identical everywhere", async function() {
      await a.doc.applyUserActions([
        ["AddColumn", "Participants", "Ticket",
          { type: "Any", isFormula: true, formula: "RANDBETWEEN(1, 1000000000)" }],
        ["AddColumn", "Participants", "Registered", {
          type: "DateTime:Europe/Paris", isFormula: false, formula: "NOW()", recalcWhen: 2,
        }],
        ["AddRecord", "Participants", null, { FirstName: "Léa", Age: 22 }],
      ]);
      await b.doc.sync();
      const aliceTable = await tableValues(a, "Participants");
      assert.isTrue(aliceTable[3].Ticket.every(v => typeof v === "number"));
      assert.equal(new Set(aliceTable[3].Ticket).size, 4);
      assert.isNumber(aliceTable[3].Registered[3]);
      assert.deepEqual(await tableValues(b, "Participants"), aliceTable);
    });

    it("undoes changes for everyone", async function() {
      const res = await b.doc.applyUserActions([["RemoveRecord", "Participants", 2]]);
      await a.doc.sync();
      assert.deepEqual((await tableValues(a, "Participants"))[2], [1, 3, 4]);
      const undone = await b.doc.applyUserActionsById([res.actionNum], [res.actionHash!], true);
      assert.isTrue(undone.isModification);
      await a.doc.sync();
      const table = await tableValues(a, "Participants");
      assert.deepEqual(table[2], [1, 2, 3, 4]);
      assert.deepEqual(await tableValues(b, "Participants"), table);
      assert.isTrue(a.received[a.received.length - 1].actionGroup.isUndo);
    });

    it("lets a newcomer load from the latest snapshot", async function() {
      await a.doc.sync();
      assert.isAbove(relay.snapshots.length, 1);
      assert.isAbove(relay.snapshots[relay.snapshots.length - 1].actionNum, 0);
      const d = await join(relay, dave);
      assert.equal(d.doc.head, relay.head);
      assert.deepEqual(await tableValues(d, "Participants"), await tableValues(a, "Participants"));
      assert.lengthOf(d.received, 0);
      await assert.isRejected(d.doc.applyUserActions([["AddRecord", "Participants", null, {}]]), /No write access/);
      await a.doc.applyUserActions([["UpdateRecord", "Participants", 1, { FirstName: "Zoe" }]]);
      await d.doc.sync();
      assert.equal((await tableValues(d, "Participants"))[3].FirstName[0], "Zoe");
      leave(relay, d);
    });

    it("keeps random values when loading a snapshot followed by changes", async function() {
      // A snapshot now, then a change after it: newcomers load the snapshot, then apply the change.
      await a.doc.saveSnapshot();
      await a.doc.applyUserActions([["AddRecord", "Participants", null, { FirstName: "Eva", Age: 30 }]]);
      assert.equal(relay.snapshots[relay.snapshots.length - 1].actionNum, relay.head - 1);
      const d = await join(relay, dave);
      assert.deepEqual(await tableValues(d, "Participants"), await tableValues(a, "Participants"));
      leave(relay, d);
      await a.doc.applyUserActions([["RemoveRecord", "Participants", 5]]);
    });

    it("does not share anything when a change changes nothing", async function() {
      const head = relay.head;
      const res = await a.doc.applyUserActions([["UpdateRecord", "Participants", 1, { FirstName: "Zoe" }]]);
      assert.isFalse(res.isModification);
      assert.equal(relay.head, head);
      await a.doc.updateCurrentTime();
      assert.equal(relay.head, head);
    });

    it("reports engine errors without breaking the document", async function() {
      const head = relay.head;
      await assert.isRejected(a.doc.applyUserActions([["AddRecord", "NoSuchTable", null, {}]]), /KeyError/);
      assert.equal(relay.head, head);
      await a.doc.applyUserActions([["AddRecord", "Participants", null, { FirstName: "Noé" }]]);
      await b.doc.sync();
      assert.deepEqual(await tableValues(b, "Participants"), await tableValues(a, "Participants"));
    });
  });

  describe("ordering", function() {
    let relay: MemoryRelay;
    let ps: Participant[];

    beforeEach(async function() {
      relay = await newRelay(bob, carol);
      const a = await join(relay, alice, { create: true, snapshotEvery: 7 });
      await giveKeys(relay, DOC_SCOPE, bob, carol);
      ps = [a, await join(relay, bob, { snapshotEvery: 7 }), await join(relay, carol, { snapshotEvery: 7 })];
      await a.doc.applyUserActions([
        ["AddTable", "Log", [
          { id: "Who", type: "Text", isFormula: false },
          { id: "N", type: "Int", isFormula: false },
          { id: "Rand", type: "Any", isFormula: true, formula: "RANDBETWEEN(1, 1000000000) if $N else 0" },
        ]],
      ]);
      for (const p of ps) { await p.doc.sync(); }
    });

    afterEach(function() {
      for (const p of ps) { leave(relay, p); }
    });

    async function assertSameEverywhere() {
      const tables = await Promise.all(ps.map(p => tableValues(p, "Log")));
      for (const table of tables.slice(1)) { assert.deepEqual(table, tables[0]); }
      return tables[0];
    }

    it("orders concurrent changes from several browsers the same way everywhere", async function() {
      relay.holdBroadcasts = true;
      // Each browser makes several changes at once, while others' changes are in flight.
      await Promise.all(ps.map(async (p) => {
        for (let i = 1; i <= 5; i++) {
          await p.doc.applyUserActions([["AddRecord", "Log", null, { Who: p.member.name, N: i }]]);
          if (i === 3) { await relay.releaseBroadcasts(); relay.holdBroadcasts = true; }
        }
      }));
      await relay.releaseBroadcasts();
      for (const p of ps) { await p.doc.sync(); }
      assert.isAbove(relay.pushes.refused, 0);
      // The history is linear, without gaps, and each change is in it once.
      const changes = relay.actions.filter(a => a.kind === "change");
      assert.deepEqual(changes.map(a => a.actionNum), changes.map((_, i) => changes[0].actionNum + i));
      const table = await assertSameEverywhere();
      assert.lengthOf(table[2], 15);
      for (const name of ["Alice", "Bob", "Carol"]) {
        // Each browser's own changes are in the order it made them.
        const mine = table[2].map((_, i) => i).filter(i => table[3].Who[i] === name).map(i => table[3].N[i]);
        assert.deepEqual(mine, [1, 2, 3, 4, 5]);
      }
      // Each browser saw every change, once, in order.
      for (const p of ps) {
        const nums = p.received.map(r => r.actionGroup.actionNum).filter(n => n > changes[0].actionNum - 1);
        assert.deepEqual(nums, changes.map(a => a.actionNum));
      }
    });

    it("fetches changes it missed, when they arrive out of order", async function() {
      const [a, b] = ps;
      relay.holdBroadcasts = true;
      await a.doc.applyUserActions([["AddRecord", "Log", null, { Who: "first", N: 1 }]]);
      await a.doc.applyUserActions([["AddRecord", "Log", null, { Who: "second", N: 2 }]]);
      // Bob gets the second change first: he fetches the one he missed, and applies both in order.
      const [first, second] = relay.actions.slice(-2);
      await b.doc.receiveAction(second);
      assert.equal(b.doc.head, second.actionNum);
      await b.doc.receiveAction(first);   // (Already applied: ignored.)
      assert.deepEqual((await tableValues(b, "Log"))[3].Who, ["first", "second"]);
      relay.holdBroadcasts = false;
      for (const p of ps) { await p.doc.sync(); }
      await assertSameEverywhere();
    });

    it("applies a change once when the server's answer to it got lost", async function() {
      const [a, b] = ps;
      const realPush = a.client.pushAction.bind(a.client);
      a.client.pushAction = async (...args) => {
        await realPush(...args);
        throw new Error("Connection lost");
      };
      try {
        await assert.isRejected(a.doc.applyUserActions([["AddRecord", "Log", null, { Who: "once", N: 1 }]]),
          /Connection lost/);
      } finally {
        a.client.pushAction = realPush;
      }
      // The change got through: Alice gets it back from the server, like everyone else.
      await b.doc.sync();
      const table = await assertSameEverywhere();
      assert.deepEqual(table[3].Who, ["once"]);
    });

    it("rejects changes that aren't shaped as changes, everywhere alike", async function() {
      const [a, b, c] = ps;
      const keyId = relay.currentKey(DOC_SCOPE)!.keyId;
      const malformed = { v: 1, userActions: [["Calculate"]], stored: [["AddRecord", "Log", 1, { Who: "x" }]] } as any;
      const record = relay.pushRaw(carol.userId, keyId,
        bytesToBase64(await encryptBundle(c.doc.keyring, keyId, malformed)));
      for (const p of [a, b, c]) {
        await p.doc.sync();
        assert.deepInclude(p.skipped[p.skipped.length - 1], { actionNum: record.actionNum, skipped: true });
        assert.match(p.skipped[p.skipped.length - 1].reason, /Malformed/);
      }
      await assertSameEverywhere();
    });

    it("keeps the current time up to date once for all", async function() {
      const [a, b] = ps;
      await a.doc.applyUserActions([["AddColumn", "Log", "Now", { type: "Any", isFormula: true, formula: "NOW()" }],
        ["AddRecord", "Log", null, { Who: "t", N: 1 }]]);
      await b.doc.sync();
      // As if an hour had passed for everyone.
      for (const p of ps) { (p.doc as any)._lastTimeUpdateMs = 0; }
      const head = relay.head;
      await a.doc.updateCurrentTime();
      assert.equal(relay.head, head + 1);
      // Others, getting the update, don't make their own.
      await b.doc.sync();
      await b.doc.updateCurrentTime();
      assert.equal(relay.head, head + 1);
      await assertSameEverywhere();
    });
  });

  describe("replacing the document key while members edit", function() {
    let relay: MemoryRelay;
    let a: Participant;
    let b: Participant;
    let c: Participant;

    beforeEach(async function() {
      relay = await newRelay(bob, carol);
      a = await join(relay, alice, { create: true });
      await giveKeys(relay, DOC_SCOPE, bob, carol);
      b = await join(relay, bob);
      c = await join(relay, carol);
      await a.doc.applyUserActions([
        ["AddTable", "Notes", [{ id: "Text", type: "Text", isFormula: false }]],
        ["AddRecord", "Notes", null, { Text: "start" }],
      ]);
      for (const p of [b, c]) { await p.doc.sync(); }
    });

    afterEach(function() {
      for (const p of [a, b, c]) { leave(relay, p); }
    });

    /**
     * Removes Carol from the document, as the server does when she loses access: her keys are
     * taken away (and flagged for replacement), and changes are no longer forwarded to her.
     */
    function removeCarol() {
      relay.revoke([carol.userId]);
      relay.members = relay.members.filter(m => m.userId !== carol.userId);
      relay.disconnect(c.client);
    }

    it("refuses changes made with the replaced key, and redoes them with the new one", async function() {
      const oldKeyId = relay.currentKey(DOC_SCOPE)!.keyId;
      removeCarol();
      relay.holdBroadcasts = true;
      // Alice's next edit replaces the key, while Bob, who hasn't heard of it yet, edits too.
      await a.doc.refreshKeys();
      await a.doc.applyUserActions([["AddRecord", "Notes", null, { Text: "from Alice" }]]);
      const newKeyId = relay.currentKey(DOC_SCOPE)!.keyId;
      assert.notEqual(newKeyId, oldKeyId);
      const keyNum = relay.keys.find(k => k.keyId === newKeyId)!.actionNum;
      await b.doc.applyUserActions([["AddRecord", "Notes", null, { Text: "from Bob" }]]);
      await relay.releaseBroadcasts();
      await b.doc.sync();
      await a.doc.sync();

      // Bob's first attempt, with the old key, was refused, and never reached anyone.
      const bobPushes = relay.pushLog.filter(l => l.userId === bob.userId);
      assert.deepInclude(bobPushes, { userId: bob.userId, baseActionNum: keyNum - 1, keyId: oldKeyId,
        outcome: "refused" });
      assert.isTrue(relay.actions.filter(r => r.actionNum > keyNum).every(r => r.keyId === newKeyId));
      // His change was made again on top of the key change, with the new key, once.
      const accepted = bobPushes.filter(l => l.outcome === "accepted");
      assert.lengthOf(accepted, 1);
      assert.equal(accepted[0].keyId, newKeyId);
      assert.deepEqual((await tableValues(a, "Notes"))[3].Text, ["start", "from Alice", "from Bob"]);
      assert.deepEqual(await tableValues(b, "Notes"), await tableValues(a, "Notes"));
      assert.lengthOf(b.received.filter(r => r.fromSelf), 1);
    });

    it("keeps a member who lost the key from sharing changes, without retrying", async function() {
      removeCarol();
      // Carol, unaware, edits before the key is replaced: the server refuses it, as she no longer
      // holds the key, and her browser gives up (and undoes it locally).
      await assert.isRejected(c.doc.applyUserActions([["UpdateRecord", "Notes", 1, { Text: "carol was here" }]]),
        /holding the document key/);
      assert.deepEqual(relay.pushLog.filter(l => l.userId === carol.userId).map(l => l.outcome), ["denied"]);
      assert.deepEqual((await tableValues(c, "Notes"))[3].Text, ["start"]);

      // Once the key is replaced, her attempts (with the old key) are refused, and she can't
      // follow nor make them again with the new key she doesn't have.
      await a.doc.refreshKeys();
      await a.doc.applyUserActions([["AddRecord", "Notes", null, { Text: "after" }]]);
      const head = relay.head;
      await assert.isRejected(c.doc.applyUserActions([["UpdateRecord", "Notes", 1, { Text: "again" }]]),
        MissingKeyError);
      // (Whether the server refused it or her browser couldn't even encrypt it, nothing got
      // through, and she didn't keep trying.)
      const outcomes = relay.pushLog.filter(l => l.userId === carol.userId).map(l => l.outcome);
      assert.notInclude(outcomes, "accepted");
      assert.isAtMost(outcomes.length, 2);
      assert.equal(relay.head, head);
      assert.deepEqual((await tableValues(c, "Notes"))[3].Text, ["start"]);
      assert.notInclude(JSON.stringify(await readableWithDocKey(relay)), "carol was here");
      await b.doc.sync();
      assert.deepEqual((await tableValues(b, "Notes"))[3].Text, ["start", "after"]);
    });
    it("keeps editing when keys can't be replaced, and replaces them on a later edit", async function() {
      const oldKeyId = relay.currentKey(DOC_SCOPE)!.keyId;
      removeCarol();
      await a.doc.refreshKeys();
      // The encryption service fails once: the edit still goes through, with the current key.
      const createDocumentKey = sinon.stub(vault, "createDocumentKey").rejects(new Error("vault unavailable"));
      try {
        await a.doc.applyUserActions([["AddRecord", "Notes", null, { Text: "meanwhile" }]]);
      } finally {
        createDocumentKey.restore();
      }
      assert.lengthOf(a.rotationFailures, 1);
      assert.equal(relay.currentKey(DOC_SCOPE)!.keyId, oldKeyId);
      assert.isTrue(relay.currentKey(DOC_SCOPE)!.rotateOnNextEdit);
      await b.doc.sync();
      assert.deepEqual((await tableValues(b, "Notes"))[3].Text, ["start", "meanwhile"]);

      // The next edit replaces it.
      await a.doc.applyUserActions([["AddRecord", "Notes", null, { Text: "after" }]]);
      const newKeyId = relay.currentKey(DOC_SCOPE)!.keyId;
      assert.notEqual(newKeyId, oldKeyId);
      assert.sameMembers(relay.wraps.filter(w => w.keyId === newKeyId).map(w => w.userId), [alice.userId, bob.userId]);
      await b.doc.sync();
      assert.deepEqual((await tableValues(b, "Notes"))[3].Text, ["start", "meanwhile", "after"]);
    });

    it("saves the document along with replacing a key", async function() {
      removeCarol();
      await a.doc.refreshKeys();
      await a.doc.applyUserActions([["UpdateRecord", "Notes", 1, { Text: "edited" }]]);
      // One step: the key change and the snapshot under it.
      assert.equal(relay.keyChangeSnapshots, 1);
      const newKey = relay.currentKey(DOC_SCOPE)!;
      const latest = relay.snapshots[relay.snapshots.length - 1];
      assert.deepInclude(latest, { actionNum: newKey.actionNum, keyId: newKey.keyId });
      // Bob, given only the new key, opens it.
      relay.wraps = relay.wraps.filter(w => w.userId !== bob.userId || w.keyId === newKey.keyId);
      const b2 = await join(relay, bob);
      assert.deepEqual((await tableValues(b2, "Notes"))[3].Text, ["edited"]);
      leave(relay, b2);
    });
  });

  describe("against a server changing keys", function() {
    it("refuses key changes members didn't make", async function() {
      const relay = await newRelay(bob);
      const a = await join(relay, alice, { create: true });
      await giveKeys(relay, DOC_SCOPE, bob);
      await a.doc.applyUserActions([["AddRecord", "Table1", null, { A: "before" }]]);
      // The server says the document key was replaced (giving Alice's copy of it as the new one).
      const current = relay.currentKey(DOC_SCOPE)!;
      relay.actions.push({ actionNum: relay.head + 1, kind: "key", keyId: current.keyId,
        payload: "", userId: bob.userId, timeMs: Date.now() });
      await assert.isRejected(a.doc.sync(), /weren't made by members/);
      // The document can't be used anymore.
      await assert.isRejected(a.doc.applyUserActions([["AddRecord", "Table1", null, { A: "after" }]]),
        /weren't made by members/);
      leave(relay, a);
    });

    it("never uses keys the server made up", async function() {
      // A fresh document, whose key the server replaces with one it made for the members.
      const relay2 = await newRelay(bob);
      const a2 = await join(relay2, alice, { create: true });
      await a2.doc.applyUserActions([["AddRecord", "Table1", null, { A: "before" }]]);
      const fakeKeyId = makeKeyId(DOC_SCOPE);
      const wraps = await vault.createDocumentKey([recipient(alice)]);
      for (const key of relay2.keys) { key.current = false; }
      relay2.keys.push({ keyId: fakeKeyId, scope: DOC_SCOPE, current: true, rotateOnNextEdit: false,
        actionNum: relay2.head + 1 });
      relay2.wraps.push({ keyId: fakeKeyId, userId: alice.userId, keyVersion: 1,
        wrappedKey: bytesToBase64(wraps.get(vaultIdFor(alice))!.wrappedKey) });
      relay2.actions.push({ actionNum: relay2.head + 1, kind: "key", keyId: fakeKeyId, payload: "",
        userId: bob.userId, timeMs: Date.now() });
      await assert.isRejected(a2.doc.sync(), /weren't made by members/);
      // Reopening: the made-up key isn't used to write anything.
      leave(relay2, a2);
      const reopened = await join(relay2, alice).catch(e => e);
      assert.match(String(reopened), /weren't made by members/);
      assert.isFalse(relay2.actions.some(act => act.kind === "change" && act.keyId === fakeKeyId));
    });

    it("checks that copies of keys are of the keys members recorded", async function() {
      const relay = await newRelay(bob);
      const a = await join(relay, alice, { create: true });
      // The server gives Alice a copy of another key, under the document key's id.
      const keyId = relay.currentKey(DOC_SCOPE)!.keyId;
      const wrap = relay.wraps.find(w => w.keyId === keyId && w.userId === alice.userId)!;
      const other = await vault.createDocumentKey([recipient(alice)]);
      wrap.wrappedKey = bytesToBase64(other.get(vaultIdFor(alice))!.wrappedKey);
      const keyring = new Keyring(vault, async () => relay.getKeys(alice.userId), relay.getKeys(alice.userId));
      keyring.setHistory(a.doc.keyring.history);
      await assert.isRejected(keyring.encrypt(keyId, new Uint8Array([1])), /is of another key/);
      leave(relay, a);
    });
  });
});
