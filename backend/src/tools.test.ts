import { writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { loadRules } from "./rules.js";
import { scanDir, scanRepoTools, type Run } from "./tools.js";

const rules = loadRules();
const outPath = (args: string[]) => args[args.indexOf(args.includes("--report-path") ? "--report-path" : "--output") + 1]!;
const fake: Run = async (cmd, args) => {
  if (args.some((a) => a === "version" || a === "--version")) return `${cmd} 1.2.3\n`;
  const report = {
    gitleaks: [{ RuleID: "db-url-with-password", File: "/src/lib/db.ts", StartLine: 4, Description: "DB URL" }],
    semgrep: { results: [] },
    trivy: {},
  }[cmd];
  if (report) writeFileSync(outPath(args), JSON.stringify(report));
  return "";
};

describe("scanDir", () => {
  it("runs every tool and returns findings with repo-relative paths", async () => {
    const f = await scanDir("/src", rules, "dir", fake);
    expect(f.find((x) => x.rule_id === "TOOL-SEC-002")!.evidence).toEqual(["lib/db.ts:4: DB URL"]);
    expect(f.find((x) => x.rule_id === "TOOL-PWD-001")!.status).toBe("pass");
    // trivy runs but no control maps its built-in checks yet, so only gitleaks and semgrep yield findings.
    expect(new Set(f.map((x) => x.tool))).toEqual(new Set(["gitleaks", "semgrep"]));
  });
  it("fails loudly when a tool is missing, instead of reporting a clean scan", async () => {
    await expect(scanDir("/src", rules, "dir", async () => { throw new Error("ENOENT gitleaks"); })).rejects.toThrow(/ENOENT/);
  });
  it("rejects a malformed repo name before running anything", async () => {
    await expect(scanRepoTools("x; rm -rf /", rules, fake)).rejects.toThrow(/Invalid repo/);
  });
});
