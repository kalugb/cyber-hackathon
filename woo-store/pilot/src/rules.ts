import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import type { Rule } from "./types.js";

const RULES_FILE = fileURLToPath(new URL("../rules/pilot.yaml", import.meta.url));

export function loadRules(file = RULES_FILE): Rule[] {
  const rules = parse(readFileSync(file, "utf8")) as Rule[];
  for (const r of rules) {
    for (const k of ["id", "title", "ref", "severity", "weight", "policy"] as const) {
      if (r[k] === undefined) throw new Error(`Rule ${r.id ?? "?"} is missing ${k}`);
    }
  }
  if (new Set(rules.map((r) => r.id)).size !== rules.length) throw new Error("Duplicate rule id");
  return rules;
}

export const ruleById = (rules: Rule[], id: string) => {
  const r = rules.find((x) => x.id === id);
  if (!r) throw new Error(`Unknown rule ${id}`);
  return r;
};
