// Usage: npm run scan -- https://shop.example [--probe] [--explain]
import { loadRules } from "./rules.js";
import { collectWeb } from "./collectWeb.js";
import { evaluate, score, topRisks } from "./engine.js";
import { explain } from "./llm.js";

const [url, ...flags] = process.argv.slice(2);
if (!url) throw new Error("Pass a URL");
const rules = loadRules();
const web = await collectWeb(url, rules, { probe: flags.includes("--probe") });
const findings = evaluate(rules, { web });
console.log("score:", score(findings));
for (const f of topRisks(findings, 10)) console.log(`[${f.severity}] ${f.rule_id}`, f.evidence);
if (flags.includes("--explain")) console.log(JSON.stringify(await explain(topRisks(findings, 3), rules), null, 2));
