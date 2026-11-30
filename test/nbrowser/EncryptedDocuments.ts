/**
 * Encrypted documents, in the browser: creation, editing, and the guarantee that the server only
 * ever stores ciphertext. Uses the mock provider (hardcoded key) in place of a real key provider.
 */
import { UserAPI } from "app/common/UserAPI";
import { SQLiteDB } from "app/server/lib/SQLiteDB";
import * as gu from "test/nbrowser/gristUtils";
import { server, setupTestSuite } from "test/nbrowser/testUtils";
import { EnvironmentSnapshot } from "test/server/testUtils";

import * as path from "path";

import { assert } from "chai";
import { driver, Key } from "mocha-webdriver";

describe("EncryptedDocuments", function() {
  this.timeout("300s");
  const cleanup = setupTestSuite();
  let envSnapshot: EnvironmentSnapshot;
  let owner: gu.Session;
  let ownerApi: UserAPI;

  // Loading the data engine into the browser takes a few seconds the first time.
  const ENGINE_LOAD_MS = 60000;

  before(async function() {
    envSnapshot = new EnvironmentSnapshot();
    process.env.GRIST_ENCRYPTION_FEATURE_ENABLED = "true";
    process.env.GRIST_ENCRYPTION_PROVIDER = "mock";
    await server.restart();
    owner = await gu.session().user("user1").teamSite.login();
    ownerApi = owner.createHomeApi();
  });

  after(async function() {
    envSnapshot.restore();
    await server.restart();
  });

  /** All the ciphertext the server stores for a document, in its file. */
  async function storedPayloads(docId: string) {
    const db = await SQLiteDB.openDBRaw(path.join(server.testDocDir, `${docId}.grist`));
    try {
      return {
        actions: await db.all("SELECT keyId, payload FROM _gristsys_EncryptedActions WHERE kind = 'change'"),
        snapshots: await db.all("SELECT keyId, payload FROM _gristsys_EncryptedSnapshots"),
      };
    } finally {
      await db.close();
    }
  }

  async function allStoredText(docId: string): Promise<string> {
    const { actions, snapshots } = await storedPayloads(docId);
    return [...actions, ...snapshots].map(r => Buffer.from(r.payload).toString("latin1")).join("\n");
  }

  describe("a document of one's own", function() {
    let docId: string;

    it("creates an encrypted document from the home page", async function() {
      await owner.loadDocMenu("/");
      await driver.findWait(".test-dm-add-new", 2000).click();
      await driver.findWait(".test-dm-new-encrypted-doc", 2000).click();
      await gu.waitForDocToLoad(ENGINE_LOAD_MS);
      docId = (await ownerApi.getDoc((await gu.getCurrentUrlId())!)).id;
      cleanup.addAfterAll(() => ownerApi.deleteDoc(docId));
      assert.deepEqual((await ownerApi.getDoc(docId)).options?.encryption, { version: 1 });
      assert.deepEqual(await gu.getPageNames(), ["Table1"]);
      assert.isTrue(await driver.find(".test-encrypted-tag").isDisplayed());
    });

    it("edits the document, computing formulas in the browser", async function() {
      await gu.getCell({ col: "A", rowNum: 1 }).click();
      await gu.enterCell("Confidential");
      await gu.getCell({ col: "B", rowNum: 1 }).click();
      await gu.enterCell("42");
      await gu.getCell({ col: "C", rowNum: 1 }).click();
      await gu.enterFormula("$A.upper() + str(int($B * 2))");
      assert.deepEqual(await gu.getVisibleGridCells({ cols: ["A", "B", "C"], rowNums: [1] }),
        ["Confidential", "42", "CONFIDENTIAL84"]);
    });

    it("stores only ciphertext on the server, in the document's file", async function() {
      const stored = await allStoredText(docId);
      assert.isAbove(stored.length, 0);
      for (const plaintext of ["Confidential", "CONFIDENTIAL", "upper", "Table1"]) {
        assert.notInclude(stored, plaintext);
      }
      // The server can't serve the document's data itself.
      await assert.isRejected(ownerApi.getDocAPI(docId).getRows("Table1"), /end-to-end encrypted/);
    });

    it("reopens the document with its content", async function() {
      await gu.reloadDoc();
      assert.deepEqual(await gu.getVisibleGridCells({ cols: ["A", "B", "C"], rowNums: [1] }),
        ["Confidential", "42", "CONFIDENTIAL84"]);
    });

    it("supports undo and redo", async function() {
      await gu.getCell({ col: "A", rowNum: 1 }).click();
      await gu.enterCell("Secret");
      await gu.waitForServer();
      assert.equal(await gu.getCell({ col: "C", rowNum: 1 }).getText(), "SECRET84");
      await gu.undo();
      assert.equal(await gu.getCell({ col: "C", rowNum: 1 }).getText(), "CONFIDENTIAL84");
      await gu.redo();
      assert.equal(await gu.getCell({ col: "C", rowNum: 1 }).getText(), "SECRET84");
    });

    it("never sends its data to the server through the REST API", async function() {
      const result = await driver.executeAsyncScript<string[]>(`
        const done = arguments[arguments.length - 1];
        const docApi = window.gristDocPageModel.gristDoc.get().docApi;
        const file = new File(["Leaked?"], "leak.csv", { type: "text/csv" });
        Promise.allSettled([docApi.upload([file]), docApi.addRows("Table1", { A: ["Leaked?"] })])
          .then(results => done(results.map(r => r.status === "rejected" ? String(r.reason) : "sent")));
      `);
      for (const outcome of result) { assert.match(outcome, /end-to-end encrypted/); }
    });

    it("hides what the server can't do for encrypted documents", async function() {
      // No automations, nor access rules (they would need the server to read the data).
      assert.isFalse(await driver.find(".test-tools-automations").isPresent());
      assert.isFalse(await driver.find(".test-tools-access-rules-trigger").isPresent());
      // Sharing: no server-side copies nor downloads.
      await driver.find(".test-tb-share").click();
      const menu = await driver.findWait(".grist-floating-menu", 2000).getText();
      for (const option of ["Work on a copy", "Download document", "Export as..."]) {
        assert.notInclude(menu, option);
      }
      await driver.sendKeys(Key.ESCAPE);
      // Public access can't be turned on.
      await assert.isRejected(ownerApi.updateDocPermissions(docId, { users: { "everyone@getgrist.com": "viewers" } }),
        /must remain restricted/);
    });
  });
});
