import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { parse } from "yaml";
import { z } from "zod";

export const TOOLS = ["gitleaks", "semgrep", "trivy", "nuclei"] as const;
export type Tool = (typeof TOOLS)[number];
const str = z.string();
const check = z.discriminatedUnion("type", [
  z.object({ type: z.literal("https") }),
  z.object({ type: z.literal("header_missing"), header: str }),
  z.object({ type: z.literal("header_leak"), headers: z.array(str) }),
  z.object({ type: z.literal("cookie_flags"), require: z.array(z.enum(["secure", "httponly"])) }),
  z.object({
    type: z.literal("path_exposed"),
    paths: z.array(z.object({ path: str.startsWith("/"), signature: str.optional() })),
  }),
  z.object({ type: z.literal("privacy_notice"), patterns: z.array(str) }),
  z.object({ type: z.literal("tracker_before_consent"), hosts: z.array(str) }),
  z.object({ type: z.literal("form_insecure"), fields: z.array(str) }),
  z.object({ type: z.literal("text_present"), patterns: z.array(str) }),
  z.object({ type: z.literal("file_exists"), pattern: str, except: str.optional() }),
  z.object({ type: z.literal("regex_in_repo"), pattern: str, exclude: z.array(str).default([]) }),
  z.object({
    type: z.literal("dep_below"),
    deps: z.array(z.object({ name: str, below: str })),
  }),
  // Evaluated by a scanner adapter, not by engine.ts: fails when the tool reports any of these rule ids.
  z.object({ type: z.literal("tool"), tool: z.enum(TOOLS), ids: z.array(str).min(1) }),
]);

export const ruleSchema = z.object({
  id: str,
  title: str,
  ref: str,
  severity: z.enum(["low", "medium", "high", "critical"]),
  weight: z.number().int().min(1).max(10),
  source: z.enum(["url", "repo"]),
  description: str,
  fix_hint: str,
  fix_type: z.enum(["pr", "guide"]).optional(), // pr: agent opens a pull request; guide: owner follows steps
  check,
});
export type Rule = z.infer<typeof ruleSchema>;

export function loadRules(dir = fileURLToPath(new URL("../rules", import.meta.url))): Rule[] {
  const rules = readdirSync(dir)
    .filter((f) => f.endsWith(".yaml"))
    .flatMap((f) => z.array(ruleSchema).parse(parse(readFileSync(join(dir, f), "utf8"))));
  const ids = new Set(rules.map((r) => r.id));
  if (ids.size !== rules.length) throw new Error("Duplicate rule id");
  return rules;
}
