import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";

export const USER_AGENT = "ComplianceScanner/0.1 (+https://example.com/scanner-info; passive compliance check)";
const MAX_BYTES = 1_000_000;
const MAX_REDIRECTS = 5;

const blocked = new net.BlockList();
for (const [a, p] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blocked.addSubnet(a, p, "ipv4");
for (const [a, p] of [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]] as const)
  blocked.addSubnet(a, p, "ipv6");

export function isBlockedIp(ip: string): boolean {
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  const addr = mapped?.[1] ?? ip;
  return blocked.check(addr, net.isIPv6(addr) ? "ipv6" : "ipv4");
}

// Validates the address at connect time, so DNS rebinding cannot swap in a private IP.
const safeLookup: net.LookupFunction = (host, opts, cb) =>
  dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
    if (err) return (cb as any)(err);
    const bad = addrs.find((a) => isBlockedIp(a.address));
    if (bad || addrs.length === 0) return (cb as any)(new Error(`Blocked address for ${host}`));
    if ((opts as any).all) return (cb as any)(null, addrs);
    (cb as any)(null, addrs[0]!.address, addrs[0]!.family);
  });

export type FetchResult = {
  url: string;
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
};

function once(url: URL, timeoutMs: number): Promise<FetchResult> {
  return new Promise((resolve, reject) => {
    if (url.protocol !== "http:" && url.protocol !== "https:") return reject(new Error("Only http(s) URLs are allowed"));
    if (net.isIP(url.hostname) && isBlockedIp(url.hostname)) return reject(new Error("Blocked address"));
    const lib = url.protocol === "https:" ? https : http;
    const req = lib.request(
      url,
      { method: "GET", lookup: safeLookup, timeout: timeoutMs, headers: { "user-agent": USER_AGENT, accept: "*/*" } },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > MAX_BYTES) return void res.destroy();
          chunks.push(c);
        });
        const done = () => {
          const headers: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) if (k !== "set-cookie") headers[k] = [v].flat().join(", ");
          resolve({
            url: url.href,
            status: res.statusCode ?? 0,
            headers,
            setCookies: res.headers["set-cookie"] ?? [],
            body: Buffer.concat(chunks).toString("utf8"),
          });
        };
        res.on("end", done);
        res.on("close", done);
      },
    );
    req.on("timeout", () => req.destroy(new Error("Request timed out")));
    req.on("error", reject);
    req.end();
  });
}

/** GET with SSRF protection, manual redirects (each hop re-validated), timeout and size cap. */
export async function safeFetch(input: string, timeoutMs = 10_000): Promise<FetchResult> {
  let url = new URL(input);
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const r = await once(url, timeoutMs);
    const loc = r.headers.location;
    if (r.status >= 300 && r.status < 400 && loc) {
      url = new URL(loc, url);
      continue;
    }
    return r;
  }
  throw new Error("Too many redirects");
}
