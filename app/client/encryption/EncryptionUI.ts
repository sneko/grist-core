/**
 * User interface for encrypted documents' keys: private columns (in the column's settings and
 * headers), and members' access (in the document's settings). Only shown for encrypted
 * documents, through DocComm.encryption (see types.ts).
 */
import { makeT } from "app/client/lib/localization";
import { SectionItem } from "app/client/ui/SettingsLayout";
import { theme } from "app/client/ui2018/cssVars";
import { icon } from "app/client/ui2018/icons";

import { DomContents, MultiHolder, styled } from "grainjs";

import type { GristDoc } from "app/client/components/GristDoc";
import type { IDocEncryption } from "app/client/encryption/types";

const t = makeT("EncryptionUI");

function getEncryption(gristDoc: GristDoc): IDocEncryption | undefined {
  return gristDoc.docComm.encryption;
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

const cssStatus = styled("div", `
  display: flex;
  align-items: center;
  gap: 4px;
  color: ${theme.controlPrimaryBg};
  --icon-color: ${theme.controlPrimaryBg};
`);
