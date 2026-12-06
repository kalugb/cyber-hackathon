import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Server } from "node:http";
import type { SupabaseClient } from "@supabase/supabase-js";
import { buildApp } from "./app.js";
import { applyEdits, evidencePath, renderDiff } from "./fixes.js";
import { proposeEdits } from "./llm.js";
import { loadRules } from "./rules.js";

let server: Server;
let base: string;
beforeAll(async () => {
  const app = buildApp({ db: {} as SupabaseClient, authenticate: async (t) => (t === "good" ? "user-1" : null), enqueue: async () => {} });
  server = app.listen(0);
  base = `http://localhost:${(server.address() as { port: number }).port}`;
});
afterAll(() => void server.close());

const post = (body: unknown, token = "good") =>
  fetch(`${base}/api/scans`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify(body) });

describe("POST /api/scans validation", () => {
  it("health is public", async () => expect((await fetch(`${base}/api/health`)).status).toBe(200));
  it("rejects unauthenticated", async () => expect((await post({}, "bad")).status).toBe(401));
  it("requires consent", async () => expect((await post({ url: "https://a.my" })).status).toBe(400));
  it("requires an input", async () => expect((await post({ consent: true })).status).toBe(400));
  it("rejects bad url and repo", async () => {
    expect((await post({ consent: true, url: "ftp://a.my" })).status).toBe(400);
    expect((await post({ consent: true, repo: "not a repo" })).status).toBe(400);
  });
});

describe("policies validation", () => {
  const up = (body: BodyInit, qs = "?name=Acme", token = "good") =>
    fetch(`${base}/api/policies${qs}`, { method: "POST", headers: { "content-type": "application/pdf", authorization: `Bearer ${token}` }, body });
  it("rejects unauthenticated", async () => expect((await up("%PDF-1", "?name=A", "bad")).status).toBe(401));
  it("requires a name", async () => expect((await up("%PDF-1", "")).status).toBe(400));
  it("rejects non-PDF bytes", async () => expect((await up("hello")).status).toBe(400));
  it("rejects an unknown status", async () => {
    const r = await fetch(`${base}/api/policies/x`, { method: "PATCH", headers: { "content-type": "application/json", authorization: "Bearer good" }, body: JSON.stringify({ status: "nope" }) });
    expect(r.status).toBe(400);
  });
});

describe("fixes", () => {
  it("extracts paths from evidence", () => {
    expect(evidencePath("src/a.ts:12: el.innerHTML = x")).toBe("src/a.ts");
    expect(evidencePath("package.json: lodash@4 (safe from 4.17.21)")).toBe("package.json");
    expect(evidencePath("Tracked file: .env")).toBeUndefined();
  });
  it("applies edits once and rejects stale ones", () => {
    const files = new Map([["a.ts", "x = 1;\ny = 2;"]]);
    const e = [{ path: "a.ts", find: "y = 2;", replace: "y = 3;" }];
    expect(applyEdits(files, e)).toEqual([{ path: "a.ts", content: "x = 1;\ny = 3;" }]);
    expect(() => applyEdits(new Map([["a.ts", "nothing"]]), e)).toThrow(/changed/);
    expect(renderDiff(e)).toContain("+ y = 3;");
  });
  it("rejects LLM edits that do not match the files", async () => {
    const rule = loadRules()[0]!;
    const finding = { rule_id: rule.id, source: "repo" as const, status: "fail" as const, severity: "low" as const, weight: 1, evidence: [] };
    const reply = (edits: unknown) =>
      (async () => new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ edits }) } }] }))) as unknown as typeof fetch;
    const provs = [{ name: "g", base: "https://g", key: "k", model: "m" }];
    const files = [{ path: "a.ts", content: "a b" }];
    await expect(proposeEdits(rule, finding, files, { provs, fetch: reply([{ path: "a.ts", find: "zzz", replace: "q" }]) })).rejects.toThrow(/exactly once/);
    await expect(proposeEdits(rule, finding, files, { provs, fetch: reply([{ path: "a.ts", find: "a", replace: "q" }]) })).resolves.toHaveLength(1);
  });
});
