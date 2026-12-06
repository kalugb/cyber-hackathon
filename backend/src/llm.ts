import { z } from "zod";
import type { Rule } from "./rules.js";
import type { Finding } from "./engine.js";

type Provider = { name: string; base: string; key: string; model: string };
type Msg = { role: "system" | "user"; content: string };

export function providers(env = process.env): Provider[] {
  const list: Provider[] = [];
  if (env.GROQ_API_KEY && env.GROQ_LLM_MODEL)
    list.push({ name: "groq", base: "https://api.groq.com/openai/v1", key: env.GROQ_API_KEY, model: env.GROQ_LLM_MODEL });
  if (env.NVIDIA_NIM_API_KEY && env.NVIDIA_NIM_LLM_MODEL)
    list.push({ name: "nvidia", base: "https://integrate.api.nvidia.com/v1", key: env.NVIDIA_NIM_API_KEY, model: env.NVIDIA_NIM_LLM_MODEL });
  return list;
}

const lang = z.object({ summary: z.string(), consequence: z.string(), steps: z.array(z.string()).min(1) });
export const explanationSchema = z.object({
  items: z.array(z.object({ rule_id: z.string(), who: z.enum(["you", "developer", "host"]), en: lang, bm: lang })),
});
export type Explanation = z.infer<typeof explanationSchema>["items"][number];

const SYSTEM = `You explain website security and PDPA (Malaysia) compliance findings to a non-technical shop owner.
Rules: use ONLY the findings provided. Never invent rule_ids, facts or evidence. Plain words, no jargon, short sentences.
For each finding return: rule_id (exactly as given), who (who should act: "you", "developer" or "host"),
and for both en (English) and bm (Bahasa Malaysia): summary (what is wrong, 1-2 sentences), consequence (why it matters under PDPA, 1 sentence, no invented fines),
steps (3-6 short numbered actions as strings, starting with "1. ").
Reply with ONLY JSON: {"items":[{"rule_id":"...","who":"you","en":{"summary":"","consequence":"","steps":[]},"bm":{...}}]}`;

async function call(p: Provider, messages: Msg[], f: typeof fetch): Promise<string> {
  const res = await f(`${p.base}/chat/completions`, {
    method: "POST",
    headers: { authorization: `Bearer ${p.key}`, "content-type": "application/json" },
    body: JSON.stringify({ model: p.model, messages, temperature: 0.2, response_format: { type: "json_object" } }),
    signal: AbortSignal.timeout(45_000),
  });
  if (!res.ok) throw new Error(`${p.name} HTTP ${res.status}`);
  const text = (await res.json() as any).choices?.[0]?.message?.content;
  if (typeof text !== "string") throw new Error(`${p.name} empty reply`);
  return text;
}

export type Deps = { provs?: Provider[]; fetch?: typeof fetch };

/** Tries each provider in order (Groq, then NVIDIA); a failure, bad JSON, or a failed `parse` moves to the next. */
export async function completeJson<T>(messages: Msg[], parse: (raw: unknown) => T, deps: Deps): Promise<T> {
  let last: unknown = new Error("No LLM provider configured");
  for (const p of deps.provs ?? providers()) {
    try {
      return parse(JSON.parse(await call(p, messages, deps.fetch ?? fetch)));
    } catch (e) {
      last = e;
    }
  }
  throw last;
}

export async function explain(failed: Finding[], rules: Rule[], deps: Deps = {}): Promise<Explanation[]> {
  if (!failed.length) return [];
  const byId = new Map(rules.map((r) => [r.id, r]));
  const user = JSON.stringify(
    failed.map((f) => {
      const r = byId.get(f.rule_id)!;
      return { rule_id: f.rule_id, title: r.title, description: r.description, law: r.ref, fix_hint: r.fix_hint, evidence: f.evidence };
    }),
  );
  const ids = new Set(failed.map((f) => f.rule_id));
  return completeJson(
    [{ role: "system", content: SYSTEM }, { role: "user", content: user }],
    (raw) => {
      const out = explanationSchema.parse(raw);
      if (out.items.some((i) => !ids.has(i.rule_id))) throw new Error("LLM returned an unknown rule_id");
      return out.items;
    },
    deps,
  );
}

export const editsSchema = z.object({
  edits: z.array(z.object({ path: z.string(), find: z.string().min(1), replace: z.string() })).min(1).max(5),
});
export type Edit = z.infer<typeof editsSchema>["edits"][number];

const FIX_SYSTEM = `You fix one security or PDPA issue in source code with the smallest possible change.
Return ONLY JSON: {"edits":[{"path":"...","find":"exact existing text","replace":"new text"}]}.
"find" must be copied exactly from the given files and appear exactly once in that file. Only edit files provided. Never add dependencies.`;

/** Asks the LLM for exact find/replace edits; edits that do not match exactly once in the given files are rejected. */
export async function proposeEdits(
  rule: Rule,
  finding: Finding,
  files: { path: string; content: string }[],
  deps: Deps = {},
): Promise<Edit[]> {
  const user = JSON.stringify({ issue: rule.title, fix_hint: rule.fix_hint, evidence: finding.evidence, files });
  return completeJson(
    [{ role: "system", content: FIX_SYSTEM }, { role: "user", content: user }],
    (raw) => {
      const { edits } = editsSchema.parse(raw);
      for (const e of edits) {
        const f = files.find((x) => x.path === e.path);
        if (!f || f.content.split(e.find).length !== 2) throw new Error(`Edit for ${e.path} does not match exactly once`);
      }
      return edits;
    },
    deps,
  );
}
