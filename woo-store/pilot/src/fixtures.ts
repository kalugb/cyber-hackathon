import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { EncryptionEvidence } from "./encryption.js";
import type { Status } from "./types.js";

export type EncryptionFixture = {
  name: string;
  label: string;
  expected_status: Status;
  scenario: string;
  evidence: EncryptionEvidence;
};

export const FIXTURE_DIR = fileURLToPath(new URL("../fixtures/encryption", import.meta.url));

/** Loads a fixture and refuses anything not clearly labelled as simulated, so fixtures can never pass as live evidence. */
export function loadFixture(name: string, dir = FIXTURE_DIR): EncryptionFixture {
  const raw = JSON.parse(readFileSync(join(dir, name.endsWith(".json") ? name : `${name}.json`), "utf8"));
  if (typeof raw.label !== "string" || !raw.label.startsWith("SIMULATED FIXTURE")) {
    throw new Error(`Fixture ${name} must have a label starting with "SIMULATED FIXTURE"`);
  }
  for (const asset of ["database", "backups"] as const) {
    for (const layer of ["software", "storage"] as const) {
      const l = raw.evidence?.[asset]?.[layer];
      if (!l || !["encrypted", "unencrypted", "unknown"].includes(l.state)) {
        throw new Error(`Fixture ${name}: evidence.${asset}.${layer}.state must be encrypted, unencrypted or unknown`);
      }
      l.simulated = true; // force the flag even if the file forgot it
    }
  }
  return { name: name.replace(/\.json$/, ""), ...raw };
}

export const listFixtures = (dir = FIXTURE_DIR) => readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
