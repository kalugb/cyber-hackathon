import { describe, expect, it } from "vitest";
import { loadRules } from "../rules.js";
import { score } from "../engine.js";
import { toFindings } from "./index.js";
import { parseGitleaks } from "./gitleaks.js";
import { parseSemgrep } from "./semgrep.js";
import { parseTrivy } from "./trivy.js";

const rules = loadRules();
const report = [
  { RuleID: "stripe-access-token", File: "shop/.env", StartLine: 2, Description: "Stripe token", Secret: "sk_live_SECRETVALUE", Match: "sk_live_SECRETVALUE" },
  { RuleID: "db-url-with-password", File: "shop/lib/db.ts", StartLine: 4, Description: "DB URL", Secret: "Sup3rS3cret2024" },
  { RuleID: "some-unmapped-rule", File: "a.ts", StartLine: 1, Description: "x", Secret: "y" },
];

describe("gitleaks adapter", () => {
  const { findings, dropped } = toFindings(rules, "gitleaks", "8.21.2", parseGitleaks(report));
  const by = Object.fromEntries(findings.map((f) => [f.rule_id, f]));

  it("maps hits to controls and drops unmapped ones", () => {
    expect(by["TOOL-SEC-001"]!.status).toBe("fail");
    expect(by["TOOL-SEC-002"]!.status).toBe("fail");
    expect(dropped.map((d) => d.id)).toEqual(["some-unmapped-rule"]);
  });
  it("stores path:line evidence and never the secret", () => {
    expect(by["TOOL-SEC-002"]!.evidence).toEqual(["shop/lib/db.ts:4: DB URL"]);
    expect(JSON.stringify(findings)).not.toMatch(/SECRETVALUE|Sup3rS3cret/);
  });
  it("records tool version and a stable hash", () => {
    const again = toFindings(rules, "gitleaks", "8.21.2", parseGitleaks(report)).findings;
    expect(by["TOOL-SEC-001"]!.tool_version).toBe("8.21.2");
    expect(again[0]!.evidence_hash).toBe(findings[0]!.evidence_hash);
  });
  it("a clean run passes every control and scores 100", () => {
    const clean = toFindings(rules, "gitleaks", "8.21.2", []).findings;
    expect(clean.every((f) => f.status === "pass")).toBe(true);
    expect(score(clean)).toBe(100);
    expect(score(findings)).toBe(0);
  });
});

describe("semgrep and trivy adapters", () => {
  it("strips the config prefix from semgrep check ids", () => {
    const hits = parseSemgrep({ results: [{ check_id: "app.worker.semgrep.plaintext-password", path: "r.ts", start: { line: 5 }, extra: { message: "m" } }] });
    expect(hits).toEqual([{ id: "plaintext-password", evidence: "r.ts:5: m" }]);
    expect(toFindings(rules, "semgrep", "1.97.0", hits).findings.find((f) => f.rule_id === "TOOL-PWD-001")!.status).toBe("fail");
  });
  it("reads trivy misconfigurations and tolerates empty results", () => {
    const hits = parseTrivy({ Results: [{ Target: "docker-compose.yml", Misconfigurations: [{ ID: "DS002", Message: "m", CauseMetadata: { StartLine: 10 } }] }] });
    expect(hits).toEqual([{ id: "DS002", evidence: "docker-compose.yml:10: m" }]);
    expect(parseTrivy({})).toEqual([]);
  });
});
