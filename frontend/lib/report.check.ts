// Run: npx tsx lib/report.check.ts
import assert from "node:assert";
import { buildHtml, groupFindings, scoreOf, type Finding } from "./report";

const f = (o: Partial<Finding>): Finding => ({ id: "1", rule_id: "R", source: "url", status: "pass", severity: "medium", weight: 1, evidence: [], fixes: [], explanation: null, ...o });
const fs = [
  f({ status: "fail", severity: "high", evidence: ["<script>alert(1)</script>"] }),
  f({ id: "2", source: "repo" }),
  f({ id: "3", source: "repo", tool: "gitleaks", status: "fail" }),
];
const g = groupFindings(fs);
assert.deepStrictEqual(g.map((x) => x.key), ["web", "rules", "tools"]);
assert.strictEqual(g[0].score, 0);
assert.strictEqual(g[1].score, 100);
assert.strictEqual(scoreOf([]), 100);
assert.deepStrictEqual(groupFindings([f({})]).map((x) => x.key), ["web"]); // empty groups dropped
const html = buildHtml("t", null, fs);
assert.ok(!html.includes("<script>alert(1)"));
assert.ok(html.includes("&lt;script&gt;alert(1)"));
for (const id of ["summary", "web", "rules", "tools", "all"]) assert.ok(html.includes(`id="${id}"`), id);
console.log("ok");
