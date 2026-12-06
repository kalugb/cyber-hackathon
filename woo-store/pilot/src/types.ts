export type Status = "Verified" | "Risk found" | "Needs evidence";

export type EvidenceItem = {
  /** Where the evidence came from, e.g. "live HTTP as pilot_editor" or "wp-cli: role capabilities". */
  source: string;
  /** Redacted observation. Never contains passwords, cookies, nonces or customer values. */
  observed: string;
  /** True when the evidence comes from a labelled fixture, not the live store. */
  simulated?: boolean;
};

/** One account's predicted access (from permission settings) next to its observed access (live). */
export type AccessComparison = {
  account: string;
  role: string;
  capability: string;
  agent_expected: "allowed" | "denied";
  actual: "allowed" | "denied" | "error";
  match: boolean;
};

export type ControlResult = {
  control_id: string;
  title: string;
  ref: string;
  status: Status;
  evidence: EvidenceItem[];
  comparisons?: AccessComparison[];
  next_action: string;
  /** True if any evidence behind the status is simulated. */
  simulated: boolean;
};

export type Rule = {
  id: string;
  title: string;
  ref: string;
  severity: "low" | "medium" | "high" | "critical";
  weight: number;
  description: string;
  fix_hint: string;
  policy: Record<string, string[]>;
};

/**
 * Maps a pilot result onto the Finding shape used by backend/src/engine.ts on
 * the daniel branch: Verified -> pass, Risk found -> fail, Needs evidence ->
 * null (the engine's "not evaluable", which is left out of the score).
 */
export function toEngineFinding(rule: Rule, r: ControlResult) {
  if (r.status === "Needs evidence") return null;
  return {
    rule_id: rule.id,
    source: "url" as const,
    status: r.status === "Verified" ? ("pass" as const) : ("fail" as const),
    severity: rule.severity,
    weight: rule.weight,
    evidence: r.status === "Risk found" ? r.evidence.map((e) => `${e.source}: ${e.observed}`) : [],
  };
}
