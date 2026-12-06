import { safeFetch } from "./safeFetch.js";
import type { Rule } from "./rules.js";

export type WebEvidence = {
  url: string;
  finalUrl: string;
  https: boolean;
  headers: Record<string, string>;
  setCookies: string[];
  html: string;
  scripts: string[];
  links: { href: string; text: string }[];
  forms: { action: string; method: string; fields: string[] }[];
  probes: { path: string; status: number; contentType: string; snippet: string }[];
  fetchedAt: string;
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const attr = (tag: string, name: string) => tag.match(new RegExp(`\\b${name}\\s*=\\s*["']([^"']*)["']`, "i"))?.[1] ?? "";

// shortcut: regex HTML parsing misses JS-rendered content, upgrade to Playwright if SPA shops matter.
export function parseHtml(html: string, base: string) {
  const abs = (u: string) => { try { return new URL(u, base).href; } catch { return u; } };
  const scripts = [...html.matchAll(/<script\b[^>]*>/gi)].map((m) => attr(m[0], "src")).filter(Boolean).map(abs);
  const links = [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)].map((m) => ({
    href: abs(attr(m[1]!, "href")),
    text: m[2]!.replace(/<[^>]+>/g, "").trim().slice(0, 80),
  }));
  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)].map((m) => ({
    action: abs(attr(m[1]!, "action")),
    method: (attr(m[1]!, "method") || "get").toLowerCase(),
    fields: [...m[2]!.matchAll(/<(?:input|textarea|select)\b[^>]*>/gi)].flatMap((f) =>
      [attr(f[0], "name"), attr(f[0], "type")].filter(Boolean).map((s) => s.toLowerCase()),
    ),
  }));
  return { scripts, links, forms };
}

export async function collectWeb(inputUrl: string, rules: Rule[], opts: { probe: boolean }): Promise<WebEvidence> {
  const page = await safeFetch(inputUrl);
  const parsed = parseHtml(page.body, page.url);
  const probes: WebEvidence["probes"] = [];
  if (opts.probe) {
    const paths = new Set<string>();
    for (const r of rules) if (r.check.type === "path_exposed") r.check.paths.forEach((p) => paths.add(p.path));
    for (const path of paths) {
      await sleep(500); // ~2 req/s
      try {
        const r = await safeFetch(new URL(path, page.url).href, 8_000);
        probes.push({ path, status: r.status, contentType: r.headers["content-type"] ?? "", snippet: r.body.slice(0, 1000) });
      } catch {
        probes.push({ path, status: 0, contentType: "", snippet: "" });
      }
    }
  }
  return {
    url: inputUrl,
    finalUrl: page.url,
    https: page.url.startsWith("https:"),
    headers: page.headers,
    setCookies: page.setCookies,
    html: page.body.slice(0, 200_000),
    ...parsed,
    probes,
    fetchedAt: new Date().toISOString(),
  };
}
