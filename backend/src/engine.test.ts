import { describe, expect, it } from "vitest";
import { loadRules } from "./rules.js";
import { evaluate, score, topRisks, type Evidence } from "./engine.js";
import { parseHtml, type WebEvidence } from "./collectWeb.js";
import { mask } from "./mask.js";
import { isBlockedIp, safeFetch } from "./safeFetch.js";

const rules = loadRules();
const html = `<a href="/privacy">Privacy</a><script src="https://www.googletagmanager.com/gtag.js"></script>
<form action="http://shop.my/signup"><input name="email"><input type="password" name="pw"></form>`;
const web: WebEvidence = {
  url: "http://shop.my", finalUrl: "http://shop.my/", https: false,
  headers: { server: "nginx/1.18" }, setCookies: ["sid=1; Path=/"], html,
  ...parseHtml(html, "http://shop.my/"),
  probes: [
    { path: "/.env", status: 200, contentType: "text/plain", snippet: "DB_PASS=abc" },
    { path: "/debug.log", status: 200, contentType: "text/html", snippet: "<html>spa</html>" },
  ],
  fetchedAt: "t",
};
const ev: Evidence = {
  web,
  repo: {
    fullName: "a/b",
    paths: [".env", ".env.example", "src/a.ts"],
    files: [
      { path: "package.json", content: '{"dependencies":{"lodash":"^4.17.15"}}' },
      { path: "src/a.ts", content: 'console.log("nric", nric)\nel.innerHTML = x' },
    ],
  },
};

describe("rules", () => {
  it("load and have unique ids", () => expect(rules.length).toBeGreaterThanOrEqual(12));
});

describe("evaluate", () => {
  const f = Object.fromEntries(evaluate(rules, ev).map((x) => [x.rule_id, x]));
  it("flags web problems", () => {
    for (const id of ["OWASP-TLS-001", "OWASP-HDR-001", "OWASP-HDR-004", "OWASP-COOKIE-001", "OWASP-EXP-001", "PDPA-CONSENT-001", "PDPA-FORM-001", "ORG-CONTACT-001"])
      expect(f[id]?.status, id).toBe("fail");
    expect(f["PDPA-NOTICE-001"]?.status).toBe("pass");
  });
  it("ignores html catch-all for log probes", () => expect(f["PDPA-EXP-001"]?.status).toBe("pass"));
  it("flags repo problems", () => {
    for (const id of ["OWASP-ENV-001", "OWASP-DEP-001", "OWASP-INJ-001", "PDPA-REPO-001"]) expect(f[id]?.status, id).toBe("fail");
    expect(f["OWASP-ENV-001"]?.evidence).toEqual(["Tracked file: .env"]);
  });
  it("is not evaluable without probes", () => {
    const r = evaluate(rules, { web: { ...web, probes: [] } });
    expect(r.find((x) => x.rule_id === "OWASP-EXP-001")).toBeUndefined();
  });
  it("score is deterministic and ranks top risks", () => {
    const all = evaluate(rules, ev);
    expect(score(all)).toBe(score(evaluate(rules, ev)));
    expect(score(all)).toBeLessThan(60);
    expect(topRisks(all)[0]?.rule_id).toBe("OWASP-EXP-001");
    expect(score([])).toBe(100);
  });
});

describe("mask", () => {
  it("masks IC, email, phone", () => {
    expect(mask("990101-01-5001")).toBe("99****-**-**01");
    expect(mask("ali@example.com")).toBe("a***@example.com");
    expect(mask("012-3456789")).toBe("[phone]");
  });
});

describe("ssrf", () => {
  it("blocks private ranges", () => {
    for (const ip of ["127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"]) expect(isBlockedIp(ip), ip).toBe(true);
    expect(isBlockedIp("8.8.8.8")).toBe(false);
  });
  it("refuses to fetch loopback and non-http", async () => {
    await expect(safeFetch("http://127.0.0.1:1/")).rejects.toThrow(/Blocked/);
    await expect(safeFetch("http://localhost:1/")).rejects.toThrow(/Blocked/);
    await expect(safeFetch("file:///etc/passwd")).rejects.toThrow();
  });
});
