import type { Rule } from "./rules.js";
import type { WebEvidence } from "./collectWeb.js";
import { mask } from "./mask.js";

export type RepoEvidence = { fullName: string; files: { path: string; content: string }[]; paths: string[] };
export type Evidence = { web?: WebEvidence; repo?: RepoEvidence };
export type Finding = {
  rule_id: string;
  source: "url" | "repo";
  status: "pass" | "fail";
  severity: Rule["severity"];
  weight: number;
  evidence: string[];
  tool?: string;
  tool_version?: string;
  evidence_hash?: string;
};
type Result = { fail: boolean; evidence?: string[] } | null; // null = not evaluable

const re = (p: string) => new RegExp(p, "im");
const cmp = (a: string, b: string) => {
  const n = (v: string) => v.replace(/^[^\d]*/, "").split(".").map((x) => parseInt(x) || 0);
  const [x, y] = [n(a), n(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
};

function checkWeb(c: Rule["check"], w: WebEvidence): Result {
  switch (c.type) {
    case "https":
      return { fail: !w.https, evidence: [`Final URL: ${w.finalUrl}`] };
    case "header_missing":
      return { fail: !(c.header in w.headers), evidence: [`Header "${c.header}" not present`] };
    case "header_leak": {
      const hits = c.headers.filter((h) => w.headers[h] && /\d/.test(w.headers[h]!)).map((h) => `${h}: ${w.headers[h]}`);
      return { fail: hits.length > 0, evidence: hits };
    }
    case "cookie_flags": {
      if (!w.setCookies.length) return null;
      const bad = w.setCookies.filter((s) => c.require.some((f) => !new RegExp(`;\\s*${f}\\b`, "i").test(s)));
      return { fail: bad.length > 0, evidence: bad.map((s) => `${s.split("=")[0]} missing ${c.require.join("/")}`) };
    }
    case "path_exposed": {
      if (!w.probes.length) return null;
      const hits = c.paths.filter((p) => {
        const pr = w.probes.find((x) => x.path === p.path);
        if (!pr || pr.status !== 200) return false;
        return p.signature ? re(p.signature).test(pr.snippet) : !pr.contentType.includes("html");
      });
      return { fail: hits.length > 0, evidence: hits.map((p) => `${p.path} returned 200`) };
    }
    case "privacy_notice": {
      const found = w.links.find((l) => c.patterns.some((p) => re(p).test(l.text + " " + l.href)));
      return { fail: !found, evidence: [found ? `Found link: ${found.href}` : "No link mentioning privacy found"] };
    }
    case "tracker_before_consent": {
      // shortcut: only <script src> tags; inline snippets and tag managers' children are not seen.
      const tags = [...w.html.matchAll(/<script\b[^>]*>/gi)].map((m) => m[0]).filter((t) => !/type=["']text\/plain/i.test(t));
      const hits = tags.filter((t) => c.hosts.some((h) => t.includes(h))).map((t) => t.slice(0, 160));
      return { fail: hits.length > 0, evidence: hits };
    }
    case "form_insecure": {
      const pf = w.forms.filter((f) => f.fields.some((n) => c.fields.some((k) => n.includes(k))));
      if (!pf.length) return null;
      const bad = pf.filter((f) => !w.https || f.action.startsWith("http:"));
      return { fail: bad.length > 0, evidence: bad.map((f) => `Form to ${f.action} collects: ${f.fields.join(", ")}`) };
    }
    case "text_present": {
      const text = w.html.replace(/<[^>]+>/g, " ");
      const ok = c.patterns.some((p) => re(p).test(text));
      return { fail: !ok, evidence: [ok ? "Contact text found" : "No matching contact text on the page"] };
    }
    default:
      return null;
  }
}

function checkRepo(c: Rule["check"], r: RepoEvidence): Result {
  switch (c.type) {
    case "file_exists": {
      const hits = r.paths.filter((p) => re(c.pattern).test(p) && !(c.except && re(c.except).test(p)));
      return { fail: hits.length > 0, evidence: hits.map((p) => `Tracked file: ${p}`) };
    }
    case "regex_in_repo": {
      const rx = new RegExp(c.pattern, "im");
      const hits: string[] = [];
      for (const f of r.files) {
        if (c.exclude.some((e) => re(e).test(f.path))) continue;
        f.content.split("\n").forEach((line, i) => {
          if (rx.test(line)) hits.push(`${f.path}:${i + 1}: ${line.trim().slice(0, 140)}`);
        });
      }
      return { fail: hits.length > 0, evidence: hits.slice(0, 5) };
    }
    case "dep_below": {
      const hits: string[] = [];
      for (const f of r.files.filter((f) => f.path.endsWith("package.json"))) {
        let pkg: any;
        try { pkg = JSON.parse(f.content); } catch { continue; }
        const all = { ...pkg.dependencies, ...pkg.devDependencies } as Record<string, string>;
        for (const d of c.deps) if (all[d.name] && cmp(all[d.name]!, d.below) < 0) hits.push(`${f.path}: ${d.name}@${all[d.name]} (safe from ${d.below})`);
      }
      return { fail: hits.length > 0, evidence: hits };
    }
    default:
      return null;
  }
}

export function evaluate(rules: Rule[], ev: Evidence): Finding[] {
  const out: Finding[] = [];
  for (const r of rules) {
    const res = r.source === "url" ? (ev.web && checkWeb(r.check, ev.web)) : ev.repo && checkRepo(r.check, ev.repo);
    if (!res) continue;
    out.push({
      rule_id: r.id,
      source: r.source,
      status: res.fail ? "fail" : "pass",
      severity: r.severity,
      weight: r.weight,
      evidence: res.fail ? (res.evidence ?? []).map(mask) : [],
    });
  }
  return out;
}

const FACTOR = { low: 0.5, medium: 1, high: 1.5, critical: 2 } as const;
const pts = (f: Pick<Finding, "weight" | "severity">) => f.weight * FACTOR[f.severity];

/** Share of weighted rules passed, 0-100. Same findings always give the same score. */
export function score(findings: Finding[]): number {
  const total = findings.reduce((s, f) => s + pts(f), 0);
  if (!total) return 100;
  return Math.round(100 * (1 - findings.filter((f) => f.status === "fail").reduce((s, f) => s + pts(f), 0) / total));
}

export const topRisks = (findings: Finding[], n = 5) =>
  findings
    .filter((f) => f.status === "fail")
    .sort((a, b) => pts(b) - pts(a) || a.rule_id.localeCompare(b.rule_id))
    .slice(0, n);
