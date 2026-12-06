// Usage: npm run scan:dir -- ../demo-target   (scans files on disk with the repo tools, no DB needed)
import { loadRules } from "./rules.js";
import { score } from "./engine.js";
import { scanDir } from "./tools.js";

const dir = process.argv[2];
if (!dir) throw new Error("Pass a directory");
const rules = loadRules();
const findings = await scanDir(dir, rules, "dir");
console.log("score:", score(findings));
for (const f of findings) console.log(f.status.toUpperCase().padEnd(4), f.rule_id, f.tool, f.tool_version, f.evidence);
