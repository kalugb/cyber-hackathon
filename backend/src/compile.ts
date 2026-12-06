import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { completeJson, type Deps } from "./llm.js";
import type { Rule } from "./rules.js";

// Only checks that read the shop page. No path probing, repo regex or tool ids: an LLM must not pick those.
const str = z.string();
export const compiledSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("https") }),
  z.object({ type: z.literal("header_missing"), header: str }),
  z.object({ type: z.literal("cookie_flags"), require: z.array(z.enum(["secure", "httponly"])).min(1) }),
  z.object({ type: z.literal("privacy_notice"), patterns: z.array(str).min(1).max(10) }),
  z.object({ type: z.literal("text_present"), patterns: z.array(str).min(1).max(10) }),
  z.object({ type: z.literal("tracker_before_consent"), hosts: z.array(str).min(1).max(10) }),
]);
export type Compiled = z.infer<typeof compiledSchema>;

const SYSTEM = `You turn one website compliance requirement into ONE deterministic check from this list, or say it cannot be done.
Reply ONLY with JSON: {"check": <check or null>}. Each check FAILS the shop in the stated case:
{"type":"https"} fails when the site is not served over https.
{"type":"header_missing","header":"strict-transport-security"} fails when that response header is absent (lowercase name).
{"type":"cookie_flags","require":["secure","httponly"]} fails when a cookie lacks a listed flag.
{"type":"privacy_notice","patterns":["privacy","notis privasi"]} fails when no page link text or URL contains any pattern.
{"type":"text_present","patterns":["data protection officer","dpo@"]} fails when none of the patterns appear in the page text.
{"type":"tracker_before_consent","hosts":["google-analytics.com"]} fails when a script from that host loads on the page.
Patterns are plain words or phrases (min 4 characters), not regular expressions. Use null if the requirement is not
one of these, or if you would have to guess. Never invent a requirement that is not in the text.`;

const STOP = new Set(["this", "that", "with", "from", "have", "page", "site", "website", "http", "https", "www", "html", "body", "text", "name", "your", "they", "will", "must", "shall"]);
const ALWAYS_PRESENT = new Set(["content-type", "date", "content-length", "connection"]);
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Rejects checks that would pass or fail on nearly every site, and makes patterns literal so they cannot be abused as regexes. */
export function sanitize(c: Compiled): { check: Compiled } | { reason: string } {
  switch (c.type) {
    case "https":
      return { check: c };
    case "cookie_flags":
      return { check: c };
    case "header_missing": {
      const header = c.header.trim().toLowerCase();
      if (!/^[a-z0-9-]{2,60}$/.test(header)) return { reason: `Bad header name "${c.header}"` };
      if (ALWAYS_PRESENT.has(header)) return { reason: `Header "${header}" is on every response, so this check could never fail` };
      return { check: { type: "header_missing", header } };
    }
    case "privacy_notice":
    case "text_present": {
      const out: string[] = [];
      for (const raw of c.patterns) {
        const p = raw.trim().toLowerCase();
        if (p.length < 4 || p.length > 60 || STOP.has(p) || !/[a-z]{3}/.test(p)) return { reason: `Pattern "${raw}" is too generic, it would match almost any page` };
        out.push(escapeRe(p));
      }
      return { check: { ...c, patterns: [...new Set(out)] } };
    }
    case "tracker_before_consent": {
      const hosts = c.hosts.map((h) => h.trim().toLowerCase());
      const bad = hosts.find((h) => !/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(h));
      return bad ? { reason: `"${bad}" is not a host name` } : { check: { ...c, hosts: [...new Set(hosts)] } };
    }
  }
}

export type PolicyRow = {
  rule_id: string; title: string; source_doc: string; source_page: number; source_quote: string;
  check_type: "automated" | "manual"; check_text: string; severity: "high" | "medium" | "low";
};

/** Asks the LLM for a check, then validates it. Build time (when a person approves), never during a scan. */
export async function compileRule(r: PolicyRow, deps: Deps = {}): Promise<{ compiled: Compiled | null; skip_reason: string | null }> {
  if (r.check_type !== "automated") return { compiled: null, skip_reason: "Manual check: a person has to verify this" };
  const user = JSON.stringify({ requirement: r.source_quote, what_to_verify: r.check_text });
  const raw = await completeJson(
    [{ role: "system", content: SYSTEM }, { role: "user", content: user }],
    (x) => z.object({ check: compiledSchema.nullable() }).parse(x).check,
    deps,
  );
  if (!raw) return { compiled: null, skip_reason: "The scanner cannot test this automatically" };
  const s = sanitize(raw);
  return "check" in s ? { compiled: s.check, skip_reason: null } : { compiled: null, skip_reason: s.reason };
}

const WEIGHT = { high: 6, medium: 4, low: 2 } as const;

export function toRule(r: PolicyRow, check: Compiled): Rule {
  return {
    id: r.rule_id, title: r.title, ref: `${r.source_doc}, page ${r.source_page}`, severity: r.severity, weight: WEIGHT[r.severity],
    source: "url", description: r.source_quote, fix_hint: `Policy requirement: ${r.source_quote}`, check,
  };
}

/** The user's approved, scannable policy rules. Returns [] if they cannot be read, so a scan never fails because of them. */
export async function loadUserRules(db: SupabaseClient, userId: string, builtinIds: Set<string>): Promise<Rule[]> {
  const { data, error } = await db.from("policy_rules").select("*").eq("user_id", userId).eq("status", "approved").not("compiled", "is", null);
  if (error) { console.error("policy rules not loaded", error.message); return []; }
  return (data ?? []).flatMap((r: PolicyRow & { compiled: unknown }) => {
    const c = compiledSchema.safeParse(r.compiled);
    return c.success && !builtinIds.has(r.rule_id) ? [toRule(r, c.data)] : [];
  });
}
