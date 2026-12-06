/**
 * Runs the CaaS pilot against the private WooCommerce test store.
 *
 *   npm run pilot                        live checks, fresh test backup
 *   npm run pilot -- --no-backup         reuse the latest backup
 *   npm run pilot -- --fixture <name>    encryption check from a SIMULATED fixture
 *   npm run pilot -- --negative-control  also prove control 2 can fail: grant the editor role
 *                                        view_woocommerce_reports, rerun, then revert
 *
 * Writes pilot/out/report.json and pilot/out/report.md (git-ignored).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { checkExportBackup } from "./checks/export-backup.js";
import { collectEncryptionEvidence } from "./checks/encryption-live.js";
import { checkStaffAccess } from "./checks/staff-access.js";
import { loadConfig, STORE_ROOT } from "./config.js";
import { classifyEncryption } from "./encryption.js";
import type { Facts } from "./facts.js";
import { listFixtures, loadFixture } from "./fixtures.js";
import { buildReport, redact, toMarkdown, type FixtureRun, type NegativeControl } from "./report.js";
import { loadRules, ruleById } from "./rules.js";
import type { ControlResult } from "./types.js";
import { dockerAvailable, wp, wpJson } from "./wpcli.js";

const args = process.argv.slice(2);
const fixtureArg = args.includes("--fixture") ? args[args.indexOf("--fixture") + 1] : undefined;
const step = (s: string) => console.log(`\n==> ${s}`);

async function main() {
  const { base, accounts } = loadConfig();
  const rules = loadRules();

  step(`Checking the test store at ${base}`);
  if (!dockerAvailable()) throw new Error("Docker is not running. Start Docker Desktop, then `npm run store:up`.");
  const home = await fetch(base, { redirect: "manual" }).catch(() => null);
  if (!home || home.status >= 500) throw new Error(`The store is not answering at ${base}. Run \`npm run store:up\` (and \`npm run store:setup\` the first time).`);

  if (!args.includes("--no-backup")) {
    step("Creating a test backup with UpdraftPlus (database only)");
    const b = wpJson<{ started: boolean; new_sets: number[] }>("make-backup.php", [], 300_000);
    console.log(`    backup started: ${b.started}, new backup sets: ${b.new_sets.length}`);
  }

  step("Collecting permission settings and storage metadata (wp-cli)");
  const facts = wpJson<Facts>("pilot-facts.php");
  console.log(`    ${facts.users.length} test accounts, ${facts.synthetic_order_ids.length} synthetic orders, HPOS ${facts.hpos ? "on" : "off"}`);

  const results: ControlResult[] = [];
  step("Control 1: staff access to orders (live, per account)");
  results.push(await checkStaffAccess(ruleById(rules, "PDPA-S9-ACCESS-001"), facts, base, accounts));

  step("Control 2: export and backup permissions (live, per account)");
  results.push(await checkExportBackup(ruleById(rules, "PDPA-S9-EXPORT-001"), facts, base, accounts));

  const cryptoRule = ruleById(rules, "PDPA-S9-CRYPTO-001");
  step(`Control 3: encryption at rest (${fixtureArg ? `SIMULATED fixture ${fixtureArg}` : "live evidence"})`);
  results.push(classifyEncryption(cryptoRule, fixtureArg ? loadFixture(fixtureArg).evidence : collectEncryptionEvidence(facts)));

  step("Fixture validation (SIMULATED)");
  const fixtures: FixtureRun[] = listFixtures().map((f) => {
    const fx = loadFixture(f);
    const got = classifyEncryption(cryptoRule, fx.evidence).status;
    return { fixture: fx.name, label: fx.label, scenario: fx.scenario, expected: fx.expected_status, got, pass: got === fx.expected_status };
  });
  for (const f of fixtures) console.log(`    ${f.pass ? "ok  " : "FAIL"} ${f.fixture}: expected ${f.expected}, got ${f.got}`);

  let negative: NegativeControl | undefined;
  if (args.includes("--negative-control")) {
    const change = "wp cap add editor view_woocommerce_reports";
    step(`Negative control (live): ${change}, rerun control 2, then revert`);
    wp(["cap", "add", "editor", "view_woocommerce_reports"]);
    try {
      const r = redact(await checkExportBackup(ruleById(rules, "PDPA-S9-EXPORT-001"), wpJson<Facts>("pilot-facts.php"), base, accounts));
      negative = {
        change,
        expected: "Risk found",
        got: r.status,
        pass: r.status === "Risk found",
        reasons: r.evidence.filter((e) => e.source === "agent assessment").map((e) => e.observed),
      };
    } finally {
      wp(["cap", "remove", "editor", "view_woocommerce_reports"]);
    }
    const back = wpJson<Facts>("pilot-facts.php").roles.editor ?? [];
    negative.reverted = !back.includes("view_woocommerce_reports");
    console.log(`    ${negative.pass ? "ok  " : "FAIL"} expected Risk found, got ${negative.got}; change reverted: ${negative.reverted}`);
  }

  const report = buildReport(base, rules, results, fixtures, fixtureArg ? `fixture:${fixtureArg}` : "live", negative);
  const outDir = join(STORE_ROOT, "pilot", "out");
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "report.json"), JSON.stringify(report, null, 2));
  writeFileSync(join(outDir, "report.md"), toMarkdown(report));

  step("Results");
  for (const r of report.results) {
    const mism = r.comparisons?.filter((c) => !c.match).length ?? 0;
    console.log(`    ${r.status.padEnd(15)} ${r.control_id}${r.simulated ? " (SIMULATED)" : ""}${r.comparisons ? `  [${r.comparisons.length} probes, ${mism} mismatches]` : ""}`);
  }
  console.log(`\n    Report: pilot/out/report.md and pilot/out/report.json`);
  if (fixtures.some((f) => !f.pass) || (negative && (!negative.pass || !negative.reverted))) process.exitCode = 1;
}

main().catch((e) => {
  console.error(`\nPilot failed: ${e instanceof Error ? e.message : e}`);
  process.exitCode = 1;
});
