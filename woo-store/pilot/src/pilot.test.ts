import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { probe, statusFromProbes } from "./checks/common.js";
import { classifyEncryption } from "./encryption.js";
import { exportMeta } from "./xlsx.js";
import { listFixtures, loadFixture } from "./fixtures.js";
import { mask } from "./mask.js";
import { loadRules } from "./rules.js";
import { toEngineFinding, type ControlResult } from "./types.js";

const rules = loadRules();
const crypto = rules.find((r) => r.id === "PDPA-S9-CRYPTO-001")!;

describe("rules", () => {
  it("load the three pilot controls with policies", () => {
    expect(rules.map((r) => r.id)).toEqual(["PDPA-S9-ACCESS-001", "PDPA-S9-EXPORT-001", "PDPA-S9-CRYPTO-001"]);
    expect(rules[0].policy.order_staff_roles).toContain("shop_manager");
    expect(rules[1].policy.backup_roles).toEqual(["administrator"]);
  });
});

describe("encryption fixtures", () => {
  const names = listFixtures();
  it("cover confirmed, missing and unencrypted evidence", () => {
    const expected = names.map((n) => loadFixture(n).expected_status);
    expect(new Set(expected)).toEqual(new Set(["Verified", "Needs evidence", "Risk found"]));
  });

  for (const name of names) {
    it(`${name} classifies as its labelled expected status and is marked simulated`, () => {
      const fx = loadFixture(name);
      const result = classifyEncryption(crypto, fx.evidence);
      expect(result.status).toBe(fx.expected_status);
      expect(result.simulated).toBe(true);
      expect(result.evidence.filter((e) => e.source.includes("layer")).every((e) => e.simulated)).toBe(true);
    });
  }

  it("refuses a fixture that is not labelled as simulated", () => {
    const dir = mkdtempSync(join(tmpdir(), "caas-fx-"));
    const good = loadFixture("missing-host-evidence");
    writeFileSync(join(dir, "unlabelled.json"), JSON.stringify({ ...good, label: "real host evidence" }));
    expect(() => loadFixture("unlabelled", dir)).toThrow(/SIMULATED FIXTURE/);
  });

  it("forces the simulated flag even if a fixture omits it", () => {
    const dir = mkdtempSync(join(tmpdir(), "caas-fx-"));
    const good = loadFixture("confirmed-storage-encryption");
    const stripped = JSON.parse(JSON.stringify(good).replaceAll('"simulated":true', '"simulated":false'));
    writeFileSync(join(dir, "stripped.json"), JSON.stringify(stripped));
    expect(classifyEncryption(crypto, loadFixture("stripped", dir).evidence).simulated).toBe(true);
  });

  it("treats one covered asset as not enough when the other is unproven", () => {
    const r = classifyEncryption(crypto, loadFixture("db-encrypted-backups-missing").evidence);
    expect(r.status).toBe("Needs evidence");
    expect(r.next_action).toMatch(/backups/);
    expect(r.next_action).not.toMatch(/database and/);
  });
});

describe("engine mapping", () => {
  const base: ControlResult = { control_id: crypto.id, title: "", ref: "", status: "Verified", evidence: [], next_action: "", simulated: false };
  it("maps Verified to pass, Risk found to fail and Needs evidence to not-evaluable", () => {
    expect(toEngineFinding(crypto, base)?.status).toBe("pass");
    expect(toEngineFinding(crypto, { ...base, status: "Risk found" })?.status).toBe("fail");
    expect(toEngineFinding(crypto, { ...base, status: "Needs evidence" })).toBeNull();
  });
});

describe("mask", () => {
  it("redacts backup nonces, auth cookies, emails, phones and long tokens", () => {
    expect(mask("backup_2026-12-06-1200_KedaiMaju_a1b2c3d4e5f6-db.gz")).toBe("backup_2026-12-06-1200_KedaiMaju_[nonce]-db.gz");
    expect(mask("wordpress_logged_in_abc123=pilot%7Csecret; path=/")).toBe("wordpress_logged_in_abc123=[redacted]; path=/");
    expect(mask("aisyah.ismail.0@example.com +60 10-000 1234")).toBe("a***@example.com [phone]");
    expect(mask("key=Kd8xQ2mZp7Lw4vNr9TfY")).toBe("key=[redacted]");
    expect(mask("sha Kd8xQ2mZp7Lw4vNr9TfYKd8xQ2mZp7Lw4vNr")).toBe("sha [redacted-token]");
    expect(mask("GET /wp-content/updraft/log.8bbfbbf7c5d3.txt")).toBe("GET /wp-content/updraft/log.[nonce].txt");
  });
});

describe("live-probe status", () => {
  const p = (role: string, actual: "allowed" | "denied" | "error", expected: boolean) =>
    probe({ account: `pilot_${role}`, role, capability: "open the staff order list", agent_expected: expected, actual, policy_roles: ["administrator", "shop_manager"], observed: "" });

  it("is Verified when every probe matches the prediction and the policy", () => {
    expect(statusFromProbes([p("administrator", "allowed", true), p("editor", "denied", false)]).status).toBe("Verified");
  });
  it("is Risk found when a role outside the policy actually gets in, even if the agent predicted it", () => {
    const r = statusFromProbes([p("administrator", "allowed", true), p("editor", "allowed", true)]);
    expect(r.status).toBe("Risk found");
    expect(r.reasons[0]).toMatch(/pilot_editor/);
  });
  it("is Risk found for a stored copy reachable from the web", () => {
    expect(statusFromProbes([p("administrator", "allowed", true)], ["backup file served over HTTP"]).status).toBe("Risk found");
  });
  it("is Needs evidence when the agent's prediction disagrees with the store or a probe errors", () => {
    expect(statusFromProbes([p("editor", "denied", true)]).status).toBe("Needs evidence");
    expect(statusFromProbes([p("administrator", "error", true)]).status).toBe("Needs evidence");
  });
});

describe("export metadata", () => {
  it("counts rows and columns of an .xlsx without keeping any cell values", () => {
    const sheet = `<worksheet><sheetData><row r="1"><c r="A1"/><c r="B1"/></row><row r="2"><c r="A2"/><c r="B2"/></row><row r="3"><c r="A3"/><c r="B3"/></row></sheetData></worksheet>`;
    const m = exportMeta(storedZip("xl/worksheets/sheet1.xml", sheet), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 'attachment; filename="orders.xlsx"');
    expect(m).toMatchObject({ filename: "orders.xlsx", rows: 2, columns: 2 });
    expect(m.sha256).toMatch(/^[0-9a-f]{12}$/);
    expect(JSON.stringify(m)).not.toMatch(/A2|B3/);
  });
});

/** Builds a one-entry zip with no compression, enough to exercise the reader. */
function storedZip(name: string, text: string): Buffer {
  const data = Buffer.from(text);
  const n = Buffer.from(name);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(n.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(n.length, 28);
  const cdOffset = local.length + n.length + data.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length + n.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  return Buffer.concat([local, n, data, central, n, eocd]);
}
