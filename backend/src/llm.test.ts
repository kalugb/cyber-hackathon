import { describe, expect, it } from "vitest";
import { explain } from "./llm.js";
import { loadRules } from "./rules.js";
import type { Finding } from "./engine.js";

const rules = loadRules();
const failed: Finding[] = [{ rule_id: "OWASP-TLS-001", source: "url", status: "fail", severity: "high", weight: 8, evidence: ["x"] }];
const lang = { summary: "s", consequence: "c", steps: ["1. do"] };
const ok = (id: string) => ({ items: [{ rule_id: id, who: "you", en: lang, bm: lang }] });
const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const chat = (content: unknown) => reply({ choices: [{ message: { content: JSON.stringify(content) } }] });
const provs = [
  { name: "groq", base: "https://g", key: "k", model: "m" },
  { name: "nvidia", base: "https://n", key: "k", model: "m" },
];
const fakeFetch = (handlers: Record<string, () => Response>) => (async (u: string) => handlers[new URL(u).host]!()) as unknown as typeof fetch;

describe("explain", () => {
  it("uses Groq when it works", async () => {
    const r = await explain(failed, rules, { provs, fetch: fakeFetch({ g: () => chat(ok("OWASP-TLS-001")), n: () => { throw new Error("no"); } }) });
    expect(r[0]?.rule_id).toBe("OWASP-TLS-001");
  });
  it("falls back to NVIDIA on 429", async () => {
    const r = await explain(failed, rules, { provs, fetch: fakeFetch({ g: () => reply({}, 429), n: () => chat(ok("OWASP-TLS-001")) }) });
    expect(r).toHaveLength(1);
  });
  it("falls back on invalid JSON shape", async () => {
    const r = await explain(failed, rules, { provs, fetch: fakeFetch({ g: () => chat({ nope: 1 }), n: () => chat(ok("OWASP-TLS-001")) }) });
    expect(r).toHaveLength(1);
  });
  it("rejects invented rule ids from every provider", async () => {
    await expect(explain(failed, rules, { provs, fetch: fakeFetch({ g: () => chat(ok("FAKE-1")), n: () => chat(ok("FAKE-1")) }) })).rejects.toThrow(/unknown rule_id/);
  });
});
