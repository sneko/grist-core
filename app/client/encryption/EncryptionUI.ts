/**
 * User interface for encrypted documents' keys: private columns (in the column's settings and
 * headers), and members' access (in the document's settings). Only shown for encrypted
 * documents, through DocComm.encryption (see types.ts).
 */
import { domAsync } from "app/client/lib/domAsync";
import { makeT } from "app/client/lib/localization";
import { reportError, reportSuccess, reportWarning } from "app/client/models/errors";
import { cssLabel, cssRow } from "app/client/ui/RightPanelStyles";
import { SectionItem } from "app/client/ui/SettingsLayout";
import { hoverTooltip } from "app/client/ui/tooltips";
import { textButton } from "app/client/ui2018/buttons";
import { labeledSquareCheckbox } from "app/client/ui2018/checkbox";
import { testId, theme } from "app/client/ui2018/cssVars";
import { icon } from "app/client/ui2018/icons";
import { saveModal } from "app/client/ui2018/modals";
import { EncryptionMember } from "app/common/encryption/EncryptionTypes";

import { Computed, dom, DomContents, MultiHolder, Observable, styled } from "grainjs";

import type { GristDoc } from "app/client/components/GristDoc";
import type { IDocEncryption, KeyGrantResult } from "app/client/encryption/types";
import type { ColumnRec } from "app/client/models/entities/ColumnRec";
import type { TableRec } from "app/client/models/entities/TableRec";
import type { ViewRec } from "app/client/models/entities/ViewRec";

const t = makeT("EncryptionUI");

function getEncryption(gristDoc: GristDoc): IDocEncryption | undefined {
  return gristDoc.docComm.encryption;
}

/** An observable that recomputes whenever keys or private columns change. */
function keysVersion(owner: MultiHolder, encryption: IDocEncryption): Observable<number> {
  const version = Observable.create(owner, 0);
  owner.autoDispose(encryption.keysChanged.addListener(() => version.set(version.get() + 1)));
  return version;
}

/**
 * The "Private column" section of a column's settings: who can read the column, and (for owners)
 * the controls to change it.
 */
export function buildColumnPrivacySection(owner: MultiHolder, gristDoc: GristDoc, column: ColumnRec): DomContents {
  const encryption = getEncryption(gristDoc);
  if (!encryption) { return null; }
  const version = keysVersion(owner, encryption);
  return [
    cssLabel(t("PRIVACY")),
    dom.domComputed((use) => {
      use(version);
      const tableId = use(use(column.table).tableId);
      const colId = use(column.colId);
      const colRef = use(column.id);
      const tableRef = use(column.parentId);
      return {
        scopes: encryption.columnScopes(tableId, colId), colRef,
        ownScope: encryption.columnOwnScope(colRef),
        tableScope: tableRef ? encryption.tableScope(tableRef) : null,
      };
    }, ({ scopes, colRef, ownScope, tableScope }) =>
      buildColumnPrivacy(encryption, { scopes, colRef, ownScope, tableScope })),
  ];
}

function buildColumnPrivacy(encryption: IDocEncryption, { scopes, colRef, ownScope, tableScope }: {
  scopes: string[], colRef: number, ownScope: string | null, tableScope: string | null,
}): DomContents {
  if (!colRef) { return null; }
  if (scopes.length === 0) {
    return [
      cssHint(t("All members of the document have access to this column.")),
      encryption.isOwner ? cssRow(
        textButton(t("Make private"),
          dom.on("click", () => editAudience(encryption, { kind: "column", ref: colRef, scope: null })),
          testId("column-make-private")),
      ) : null,
    ];
  }
  // A column of a private table (without a scope of its own) is managed with its table.
  // (Its own members can then only be some of the table's: reading it takes both keys.)
  if (!ownScope && tableScope) {
    return [
      buildPrivacyStatus(encryption, "table", tableScope),
      cssHint(t("It's in a private table: who has access to it is set in the table's settings (Data tab)."),
        testId("column-private-table")),
      (encryption.isOwner && encryption.canReadScope(tableScope)) ? cssRow(
        textButton(t("Restrict to some of them"),
          dom.on("click", () => editAudience(encryption,
            { kind: "column", ref: colRef, scope: null, within: tableScope })),
          testId("column-make-private"))) : null,
    ];
  }
  if (!ownScope) {
    return cssHintWithIcon(cssHintIcon("Lock"),
      dom("div", t("This formula uses private columns: only members who can read them can see its results.")),
      testId("column-private-derived"));
  }
  return [
    buildPrivateTarget(encryption, { kind: "column", ref: colRef, scope: ownScope, within: tableScope }),
    // (Then reading it takes both keys.)
    tableScope ? cssHint(t("It's also in a private table: only members with access to both have access to it."),
      testId("column-private-in-table")) : null,
  ];
}

/**
 * The "Privacy" section of a table's settings, for encrypted documents: who can read the whole
 * table (and, for owners, the controls to change it). Summary tables follow their source.
 */
export function buildTablePrivacySection(owner: MultiHolder, gristDoc: GristDoc, table: TableRec): DomContents {
  const encryption = getEncryption(gristDoc);
  if (!encryption) { return null; }
  const version = keysVersion(owner, encryption);
  return [
    cssLabel(t("PRIVACY")),
    dom.domComputed((use) => {
      use(version);
      const tableRef = use(table.id);
      return { tableRef, scope: tableRef ? encryption.tableScope(tableRef) : null };
    }, ({ tableRef, scope }) => {
      if (!tableRef) { return null; }
      if (!scope) {
        return [
          cssHint(t("All members of the document have access to this table, except its private columns.")),
          encryption.isOwner ? cssRow(
            textButton(t("Make private"),
              dom.on("click", () => editAudience(encryption, { kind: "table", ref: tableRef, scope: null })),
              testId("table-make-private")),
          ) : null,
        ];
      }
      return [
        buildPrivateTarget(encryption, { kind: "table", ref: tableRef, scope }),
        cssHint(t("Its name, its columns and its number of rows stay visible to all members."),
          testId("table-private-visible")),
      ];
    }),
  ];
}

interface PrivacyTarget {
  kind: "column" | "table";
  ref: number;               // colRef or tableRef.
  scope: string | null;      // Null while not private yet.
  within?: string | null;    // For a column of a private table: the table's scope.
}

// What a private column or table shows: who can read it, and (for owners who can) the controls.
function buildPrivateTarget(encryption: IDocEncryption, target: PrivacyTarget & { scope: string }): DomContents {
  const readable = encryption.canReadScope(target.scope);
  const kind = target.kind;
  return [
    buildPrivacyStatus(encryption, kind, target.scope),
    (encryption.isOwner && readable) ? [
      cssRow(textButton(t("Change who has access"),
        dom.on("click", () => editAudience(encryption, target)),
        testId(`${kind}-change-audience`))),
      cssRow(textButton(t("Make public"),
        dom.on("click", () => (kind === "table" ? encryption.makeTablePublic(target.ref) :
          encryption.makeColumnPublic(target.ref)).catch(reportError)),
        testId(`${kind}-make-public`))),
    ] : null,
  ];
}

// "Private column/table", and the members who can read it.
function buildPrivacyStatus(encryption: IDocEncryption, kind: "column" | "table", scope: string): DomContents {
  const readable = encryption.canReadScope(scope);
  return [
    cssHintWithIcon(cssHintIcon("Lock"),
      dom("div", kind === "table" ?
        (readable ? t("Private table: only these members have access to it.") :
          t("Private table: you don't have access to its data.")) :
        (readable ? t("Private column: only these members have access to it.") :
          t("Private column: you don't have access to its values."))),
      testId(`${kind}-private`)),
    domAsync(encryption.getScopeAudience(scope).then(members =>
      cssAudience(members.map(m => cssMember(
        m.userId === encryption.userId ? t("{{name}} (you)", { name: m.name || m.email }) : (m.name || m.email),
        hoverTooltip(m.email),
        testId(`${kind}-audience-member`),
      ))),
    )),
  ];
}

/** Picks the members who can read a private column or table (making it private if it isn't yet). */
function editAudience(encryption: IDocEncryption, target: PrivacyTarget) {
  const isTable = target.kind === "table";
  saveModal((ctl, owner) => {
    const selected = new Map<number, Observable<boolean>>();
    const members = Observable.create<EncryptionMember[] | null>(owner, null);
    const load = async () => {
      // (Owners always have access: they aren't chosen.)
      const all = (target.within ? await encryption.getScopeAudience(target.within) : await encryption.listMembers())
        .filter(m => m.userId !== encryption.userId && m.access !== "owners");
      const audience = target.scope ? await encryption.getScopeAudience(target.scope) : [];
      for (const m of all) {
        selected.set(m.userId, Observable.create(owner, audience.some(a => a.userId === m.userId)));
      }
      if (!owner.isDisposed()) { members.set(all); }
    };
    load().catch(reportError);
    return {
      title: isTable ?
        (target.scope ? t("Who has access to this table") : t("Make this table private")) :
        (target.scope ? t("Who has access to this column") : t("Make this column private")),
      body: [
        cssHint(isTable ?
          t(`Only owners and the members you select will see this table's data and the results of formulas using it, and can change them if their role allows it. Others will see a lock instead, and can't change them. Its name, columns and number of rows stay visible.`) :
          target.within ?
            t(`Among the members with access to the table, only owners and those you select will see this column's values and the results of formulas using them, and can change them if their role allows it. Others will see a lock instead, and can't change them.`) :
            t(`Only owners and the members you select will see this column's values and the results of formulas using them, and can change them if their role allows it. Others will see a lock instead, and can't change them.`)),
        dom.domComputed(members, list => list === null ? cssHint(t("Loading…")) : list.length === 0 ?
          cssHint(t("There are no other members than owners.")) :
          list.map(m => cssRow(labeledSquareCheckbox(selected.get(m.userId)!,
            m.name ? `${m.name} (${m.email})` : m.email, testId("audience-member"))))),
      ],
      saveLabel: target.scope ? t("Save") : t("Make private"),
      width: "normal",
      saveFunc: async () => {
        const userIds = [...selected.entries()].filter(([, obs]) => obs.get()).map(([id]) => id);
        const result = target.scope ? await encryption.setScopeAudience(target.scope, userIds) :
          isTable ? await encryption.makeTablePrivate(target.ref, userIds) :
            await encryption.makeColumnPrivate(target.ref, userIds);
        reportSuccess(t("Saved"));
        reportKeyGrant({ granted: [], notReady: result.notReady });
      },
    };
  });
}

/** Tells who got access to keys, and who couldn't (members who haven't enabled encryption). */
export function reportKeyGrant(result: KeyGrantResult) {
  if (result.granted.length > 0) {
    reportSuccess(t("Gave access to {{count}} member(s).", { count: result.granted.length }));
  }
  if (result.notReady.length > 0) {
    reportWarning(t(`{{members}} haven't enabled encryption on their account yet: give them access again once they have.`, { members: result.notReady.map(m => m.name || m.email).join(", ") }));
  }
}

/**
 * A lock in the header of private columns. Not for columns that are private only as part of a
 * private table: the table's widgets show it once (see buildPrivateTableMarker()).
 */
export function buildPrivateColumnMarker(owner: MultiHolder, gristDoc: GristDoc, column: ColumnRec): DomContents {
  const encryption = getEncryption(gristDoc);
  if (!encryption) { return null; }
  const version = keysVersion(owner, encryption);
  const isPrivate = Computed.create(owner, (use) => {
    use(version);
    const tableRef = use(column.parentId);
    const tableScope = tableRef ? encryption.tableScope(tableRef) : null;
    // (For members who can't read the table, all of it is locked alike.)
    if (tableScope && !encryption.canReadScope(tableScope)) { return false; }
    return encryption.columnScopes(use(use(column.table).tableId), use(column.colId))
      .some(scope => scope !== tableScope);
  });
  return dom.maybe(isPrivate, () => cssLockIcon("Lock", testId("column-private-marker")));
}

/** A lock in the title of widgets of private tables (and in the list of raw data). */
export function buildPrivateTableMarker(owner: MultiHolder, gristDoc: GristDoc, table: TableRec): DomContents {
  const encryption = getEncryption(gristDoc);
  if (!encryption) { return null; }
  const version = keysVersion(owner, encryption);
  const scope = Computed.create(owner, (use) => {
    use(version);
    const tableRef = use(table.id);
    return tableRef ? encryption.tableScope(tableRef) : null;
  });
  return dom.maybe(scope, s => cssTableLockIcon("Lock",
    hoverTooltip(encryption.canReadScope(s) ? t("Private table: only some members have access to it.") :
      t("Private table: you don't have access to its data.")),
    testId("table-private-marker")));
}

/** A lock after the name of pages showing private tables, in the list of pages. */
export function buildPrivatePageMarker(owner: MultiHolder, gristDoc: GristDoc, view: ViewRec): DomContents {
  const encryption = getEncryption(gristDoc);
  if (!encryption) { return null; }
  const version = keysVersion(owner, encryption);
  // (A page may show several tables, in its widgets.)
  const privateTables = Computed.create(owner, (use) => {
    use(version);
    const tableRefs = use(use(view.viewSections).getObservable()).map(section => use(section.tableRef));
    return new Set(tableRefs.filter(tableRef => tableRef && encryption.tableScope(tableRef))).size;
  });
  return dom.maybe(privateTables, count => cssPageLockIcon("Lock",
    hoverTooltip(t("This page shows private tables: only some members have access to them.", { count })),
    testId("page-private-marker")));
}

/** The "Encryption" section of the document's settings: members, and their access to keys. */
export function buildEncryptionSettings(owner: MultiHolder, gristDoc: GristDoc): DomContents {
  const encryption = getEncryption(gristDoc);
  if (!encryption) { return null; }
  return SectionItem({
    id: "encryption-status",
    name: t("End-to-end encryption"),
    description: t("Its content is encrypted in members' browsers: the server can't read it"),
    value: cssStatus(icon("Lock"), t("On")),
  });
}

const cssHint = styled("div", `
  color: ${theme.lightText};
  margin: 8px 16px;
  line-height: 1.4;
`);

// A hint starting with an icon, aligned with its first line.
const cssHintWithIcon = styled(cssHint, `
  display: flex;
  align-items: flex-start;
  gap: 6px;
`);

const cssHintIcon = styled(icon, `
  flex: none;
  width: 12px;
  height: 12px;
  margin-top: 3px;
  --icon-color: ${theme.lightText};
`);

const cssAudience = styled("div", `
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin: 0 16px 8px 16px;
`);

const cssMember = styled("span", `
  border-radius: 3px;
  padding: 2px 6px;
  background-color: ${theme.pageBg};
  border: 1px solid ${theme.pagePanelsBorder};
`);

const cssLockIcon = styled(icon, `
  --icon-color: ${theme.lightText};
  width: 12px;
  height: 12px;
  margin-left: 4px;
  flex: none;
`);

const cssTableLockIcon = styled(icon, `
  --icon-color: ${theme.lightText};
  width: 12px;
  height: 12px;
  margin-right: 4px;
  flex: none;
`);

const cssPageLockIcon = styled(icon, `
  --icon-color: ${theme.lightText};
  width: 12px;
  height: 12px;
  margin: 0 4px;
  flex: none;
`);

const cssStatus = styled("div", `
  display: flex;
  align-items: center;
  gap: 4px;
  color: ${theme.controlPrimaryBg};
  --icon-color: ${theme.controlPrimaryBg};
`);
