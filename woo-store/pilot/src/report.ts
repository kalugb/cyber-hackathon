import { mask } from "./mask.js";
import type { ControlResult, Rule } from "./types.js";
import { toEngineFinding } from "./types.js";

export type FixtureRun = { fixture: string; label: string; scenario: string; expected: string; got: string; pass: boolean };

/** A deliberate, reverted misconfiguration on the live store, to show the check can report Risk found. */
export type NegativeControl = { change: string; expected: string; got: string; pass: boolean; reasons: string[]; reverted?: boolean };

export type Report = {
  generated_at: string;
  store: string;
  framing: string;
  mode: { encryption: "live" | `fixture:${string}` };
  results: ControlResult[];
  engine_findings: ReturnType<typeof toEngineFinding>[];
  fixture_validation: FixtureRun[];
  negative_control?: NegativeControl;
};

export const FRAMING =
  "Evidence for selected safeguards relevant to the Security Principle in section 9 of Malaysia's Personal Data Protection Act 2010 " +
  "(practical steps to protect personal data from loss, misuse, unauthorised access, disclosure, alteration or destruction). " +
  "Collected from a private test store holding fictional data only. This is not a legal opinion or a finding of compliance.";

/** Applies redaction to every free-text field before anything is written to disk. */
export function redact(r: ControlResult): ControlResult {
  return {
    ...r,
    evidence: r.evidence.map((e) => ({ ...e, source: mask(e.source), observed: mask(e.observed) })),
    next_action: mask(r.next_action),
  };
}

export function buildReport(
  store: string,
  rules: Rule[],
  results: ControlResult[],
  fixtures: FixtureRun[],
  encryptionMode: Report["mode"]["encryption"],
  negative?: NegativeControl,
): Report {
  const clean = results.map(redact);
  return {
    generated_at: new Date().toISOString(),
    store,
    framing: FRAMING,
    mode: { encryption: encryptionMode },
    results: clean,
    engine_findings: clean.map((r) => toEngineFinding(rules.find((x) => x.id === r.control_id)!, r)),
    fixture_validation: fixtures,
    ...(negative ? { negative_control: negative } : {}),
  };
}

const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function toMarkdown(rep: Report): string {
  const out: string[] = [];
  out.push("# CaaS WooCommerce pilot report", "");
  out.push(`Generated ${rep.generated_at} against the private test store at ${rep.store}.`, "");
  out.push(`> ${rep.framing}`, "");
  out.push("Results marked **SIMULATED** come from labelled fixtures, not from the live store.", "");
  out.push("| Control | Status | Evidence source |", "|---|---|---|");
  for (const r of rep.results) out.push(`| ${r.control_id}: ${esc(r.title)} | **${r.status}** | ${r.simulated ? "SIMULATED fixture" : "live test store"} |`);
  out.push("");

  for (const r of rep.results) {
    out.push(`## ${r.control_id}: ${r.title}`, "");
    out.push(`- **Status:** ${r.status}${r.simulated ? " (SIMULATED)" : ""}`);
    out.push(`- **Reference:** ${r.ref}`);
    out.push(`- **Next action:** ${r.next_action}`, "");
    if (r.comparisons?.length) {
      out.push("Agent prediction (from permission settings) next to what each account could actually do:", "");
      out.push("| Account | Role | Action | Agent expected | Actual | Match |", "|---|---|---|---|---|---|");
      for (const c of r.comparisons) out.push(`| ${c.account} | ${c.role} | ${esc(c.capability)} | ${c.agent_expected} | ${c.actual} | ${c.match ? "yes" : "**no**"} |`);
      out.push("");
    }
    out.push("Evidence (redacted):", "");
    for (const e of r.evidence) out.push(`- ${e.simulated ? "**SIMULATED** " : ""}*${esc(e.source)}*: ${esc(e.observed)}`);
    out.push("");
  }

  out.push("## Fixture validation (SIMULATED)", "");
  out.push("Labelled fixtures check that the encryption check reports confirmed and missing evidence correctly. They say nothing about the live store.", "");
  out.push("| Fixture | Scenario | Expected | Got | Pass |", "|---|---|---|---|---|");
  for (const f of rep.fixture_validation) out.push(`| ${f.fixture} | ${esc(f.scenario)} | ${f.expected} | ${f.got} | ${f.pass ? "yes" : "**no**"} |`);
  out.push("");

  const n = rep.negative_control;
  if (n) {
    out.push("## Negative control (live, deliberate misconfiguration, reverted)", "");
    out.push(
      `Change made on the test store: \`${n.change}\`. Control 2 was expected to report ${n.expected} and reported **${n.got}** (${n.pass ? "pass" : "FAIL"}). Change reverted: ${n.reverted ? "yes" : "**no**"}.`,
      "",
    );
    for (const r of n.reasons) out.push(`- ${esc(r)}`);
    out.push("");
  }
  return out.join("\n");
}
