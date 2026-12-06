import type { AccessComparison, Status } from "../types.js";

export type Probe = AccessComparison & {
  /** Roles the control's policy allows for this action. */
  policy_roles: string[];
  /** Redacted note on what the live request returned. */
  observed: string;
};

export function probe(
  p: Omit<Probe, "match" | "agent_expected"> & { agent_expected: boolean },
): Probe {
  const agent_expected = p.agent_expected ? "allowed" : "denied";
  return { ...p, agent_expected, match: agent_expected === p.actual };
}

/**
 * Status from live probes:
 *  - Risk found: an account outside the policy roles could actually do it, or a stored copy is reachable.
 *  - Needs evidence: a probe errored, the agent's prediction disagreed with what happened, or a policy role was blocked
 *    (the result cannot be trusted until that is explained).
 *  - Verified: every probe matched the prediction and the policy.
 */
export function statusFromProbes(probes: Probe[], extraRisks: string[] = []): { status: Status; reasons: string[] } {
  const reasons: string[] = [...extraRisks];
  for (const p of probes) {
    const inPolicy = p.policy_roles.includes(p.role);
    if (p.actual === "allowed" && !inPolicy) reasons.push(`${p.account} (${p.role}) could ${p.capability}, ${p.policy_roles.length ? `which the policy reserves for ${p.policy_roles.join(", ")}` : "which nobody should be able to do"}`);
  }
  if (reasons.length) return { status: "Risk found", reasons };
  for (const p of probes) {
    if (p.actual === "error") reasons.push(`${p.account}: ${p.capability} could not be tested (${p.observed})`);
    else if (!p.match) reasons.push(`${p.account}: agent predicted ${p.agent_expected} but the store ${p.actual} "${p.capability}"`);
    else if (p.actual === "denied" && p.policy_roles.includes(p.role)) reasons.push(`${p.account} (${p.role}) is in the policy but was blocked from ${p.capability}`);
  }
  return { status: reasons.length ? "Needs evidence" : "Verified", reasons };
}

export const stripProbe = ({ policy_roles: _p, observed: _o, ...c }: Probe) => c;
