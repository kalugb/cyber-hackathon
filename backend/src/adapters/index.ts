import { createHash } from "node:crypto";
import type { Rule, Tool } from "../rules.js";
import type { Finding } from "../engine.js";
import { mask } from "../mask.js";

/** One raw tool result: the tool's own rule id plus a one-line evidence string ("path:line: text" for repo hits). */
export type ToolHit = { id: string; evidence: string };

/**
 * Maps a tool's hits onto the `tool` rules for that tool. Every mapped rule yields a finding (pass when no hit),
 * so a clean run raises the score. Hits whose id no rule claims are returned as `dropped`.
 */
export function toFindings(rules: Rule[], tool: Tool, version: string, hits: ToolHit[]) {
  const mine = rules.flatMap((r) => (r.check.type === "tool" && r.check.tool === tool ? [{ r, ids: r.check.ids }] : []));
  const claimed = new Set(mine.flatMap((m) => m.ids));
  const findings: Finding[] = mine.map(({ r, ids }) => {
    const mapped = hits.filter((h) => ids.includes(h.id)).map((h) => mask(h.evidence));
    return {
      rule_id: r.id,
      source: r.source,
      status: mapped.length ? "fail" : "pass",
      severity: r.severity,
      weight: r.weight,
      evidence: mapped.slice(0, 5),
      tool,
      tool_version: version,
      evidence_hash: createHash("sha256").update(JSON.stringify(mapped)).digest("hex"),
    };
  });
  return { findings, dropped: hits.filter((h) => !claimed.has(h.id)) };
}
