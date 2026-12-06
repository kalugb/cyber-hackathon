import { describe, expect, it } from "vitest";
import { compileRule, sanitize, toRule, type PolicyRow } from "./compile.js";

const row: PolicyRow = {
  rule_id: "ACME-HSTS-01", title: "Use HSTS", source_doc: "Acme policy", source_page: 3, source_quote: "Sites must send HSTS.",
  check_type: "automated", check_text: "HSTS header present", severity: "high",
};
const reply = (check: unknown) =>
  ({ provs: [{ name: "g", base: "https://g", key: "k", model: "m" }],
    fetch: (async () => new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ check }) } }] }))) as unknown as typeof fetch });

describe("sanitize", () => {
  it("accepts and normalises a good check", () => {
    expect(sanitize({ type: "header_missing", header: " Strict-Transport-Security " })).toEqual({ check: { type: "header_missing", header: "strict-transport-security" } });
  });
  it("rejects checks that always pass", () => {
    expect(sanitize({ type: "header_missing", header: "Content-Type" })).toHaveProperty("reason");
    expect(sanitize({ type: "text_present", patterns: ["the"] })).toHaveProperty("reason");
    expect(sanitize({ type: "privacy_notice", patterns: ["page"] })).toHaveProperty("reason");
    expect(sanitize({ type: "text_present", patterns: [".*"] })).toHaveProperty("reason");
  });
  it("turns patterns into literals", () => {
    expect(sanitize({ type: "text_present", patterns: ["dpo@acme.my"] })).toEqual({ check: { type: "text_present", patterns: ["dpo@acme\\.my"] } });
  });
  it("rejects a tracker that is not a host name", () => {
    expect(sanitize({ type: "tracker_before_consent", hosts: ["*"] })).toHaveProperty("reason");
  });
});

describe("compileRule", () => {
  it("skips manual rules without calling the LLM", async () => {
    expect((await compileRule({ ...row, check_type: "manual" })).compiled).toBeNull();
  });
  it("keeps a valid check", async () => {
    const r = await compileRule(row, reply({ type: "header_missing", header: "strict-transport-security" }));
    expect(r.compiled).toEqual({ type: "header_missing", header: "strict-transport-security" });
    expect(toRule(row, r.compiled!)).toMatchObject({ id: "ACME-HSTS-01", source: "url", weight: 6, severity: "high" });
  });
  it("drops null, vague and invalid checks with a reason", async () => {
    expect((await compileRule(row, reply(null))).skip_reason).toMatch(/cannot test/);
    expect((await compileRule(row, reply({ type: "text_present", patterns: ["site"] }))).skip_reason).toMatch(/generic/);
    await expect(compileRule(row, reply({ type: "path_exposed", paths: [] }))).rejects.toThrow();
  });
});
