// Confirms that every planted weakness in answer-key.json is actually live.
// Run it after `npm run dev` (or against the demo VPS) and before the demo:
//
//   npm run verify
//   BASE_URL=http://<vps-ip> DATABASE_URL=postgresql://...@<vps-ip>:5432/kedai npm run verify
//
// Exit code 0 = every weakness present. Only point this at targets you own.

import net from "node:net";
import pg from "pg";

const BASE_URL = (process.env.BASE_URL ?? "http://localhost:3000").replace(/\/$/, "");
const DATABASE_URL =
  process.env.DATABASE_URL ??
  "postgresql://kedai_admin:Kd8xQ2mZp7Lw4vNr9TfY@localhost:5432/kedai";

const results = [];
async function check(id, title, fn) {
  try {
    const detail = await fn();
    results.push({ id, title, ok: true, detail });
  } catch (err) {
    results.push({ id, title, ok: false, detail: err.message || err.code || String(err) });
  }
}
function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

await check("VULN-01", "Postgres port reachable over the network", async () => {
  const { hostname, port } = new URL(DATABASE_URL);
  await new Promise((resolve, reject) => {
    const sock = net.connect({ host: hostname, port: Number(port || 5432), timeout: 3000 });
    sock.once("connect", () => { sock.destroy(); resolve(); });
    sock.once("timeout", () => { sock.destroy(); reject(new Error("timeout")); });
    sock.once("error", reject);
  });
  return `${hostname}:${port || 5432} open`;
});

await check("VULN-03", "/.env publicly served", async () => {
  const res = await fetch(`${BASE_URL}/.env`);
  const text = await res.text();
  assert(res.status === 200, `status ${res.status}`);
  assert(text.includes("DB_PASSWORD="), "DB_PASSWORD not in body");
  return "200, contains DB_PASSWORD";
});

await check("VULN-04/05", "Plain-text passwords and IC numbers in the database", async () => {
  const client = new pg.Client({ connectionString: DATABASE_URL, connectionTimeoutMillis: 3000 });
  await client.connect();
  try {
    // Counts only, never values (same approach the CaaS read-only check uses).
    const { rows: [p] } = await client.query(
      "SELECT count(*)::int AS total, count(*) FILTER (WHERE password !~ '^\\$2[aby]\\$|^\\$argon2')::int AS plain FROM users"
    );
    const { rows: [c] } = await client.query(
      "SELECT count(*)::int AS total, count(*) FILTER (WHERE ic_number ~ '^[0-9]{6}-?[0-9]{2}-?[0-9]{4}$')::int AS plain FROM customers"
    );
    assert(p.total > 0, "no users - run npm run db:seed");
    assert(p.plain > 0 && c.plain > 0, "no plain-text values found");
    return `${p.plain}/${p.total} passwords plain, ${c.plain}/${c.total} IC numbers plain`;
  } finally {
    await client.end();
  }
});

await check("VULN-06", "IDOR: /api/orders/1 readable without logging in", async () => {
  const res = await fetch(`${BASE_URL}/api/orders/1`);
  assert(res.status === 200, `status ${res.status}`);
  const order = await res.json();
  assert(order.ic_number, "no ic_number in response");
  return `order #1 of ${order.customer_name} returned with IC`;
});

await check("VULN-07", "Payment secret in the browser bundle", async () => {
  const html = await (await fetch(`${BASE_URL}/checkout?product=1`)).text();
  const srcs = [...html.matchAll(/src="(\/_next\/static\/[^"]+\.js)"/g)].map((m) => m[1]);
  assert(srcs.length > 0, "no JS chunks found on /checkout");
  for (const src of srcs) {
    const js = await (await fetch(`${BASE_URL}${src}`)).text();
    if (js.includes("kmpay_secret_")) return `found in ${src}`;
  }
  throw new Error(`not found in ${srcs.length} chunks`);
});

await check("VULN-08", "Reflected XSS on /search", async () => {
  const payload = "<img src=x onerror=alert(1)>";
  const html = await (await fetch(`${BASE_URL}/search?q=${encodeURIComponent(payload)}`)).text();
  assert(html.includes(payload), "payload not reflected raw");
  return "payload reflected unescaped";
});

await check("VULN-09", "Trackers load before consent", async () => {
  const html = await (await fetch(`${BASE_URL}/`)).text();
  const found = ["googletagmanager.com", "connect.facebook.net"].filter((d) => html.includes(d));
  assert(found.length === 2, `only found: ${found.join(", ") || "none"}`);
  return found.join(", ");
});

await check("VULN-11", "Session cookie without HttpOnly / Secure / SameSite", async () => {
  const res = await fetch(`${BASE_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "email=demo%40example.com&password=demo1234",
    redirect: "manual",
  });
  const cookie = res.headers.get("set-cookie") ?? "";
  assert(cookie.includes("kedai_uid="), "no kedai_uid cookie (is the database seeded?)");
  assert(!/httponly/i.test(cookie) && !/secure/i.test(cookie) && !/samesite/i.test(cookie), `cookie has flags: ${cookie}`);
  return cookie.split(";")[0];
});

await check("VULN-12", "Missing security headers", async () => {
  const res = await fetch(`${BASE_URL}/`);
  const missing = ["content-security-policy", "x-frame-options", "strict-transport-security", "x-content-type-options"].filter(
    (h) => !res.headers.has(h)
  );
  assert(missing.length > 0, "all security headers present");
  return `missing: ${missing.join(", ")}; x-powered-by: ${res.headers.get("x-powered-by") ?? "absent"}`;
});

await check("VULN-13", "Privacy notice is English only", async () => {
  const html = await (await fetch(`${BASE_URL}/privacy`)).text();
  assert(!/notis privasi|data peribadi/i.test(html), "Bahasa Melayu notice found");
  return "no Bahasa Melayu version";
});

const width = Math.max(...results.map((r) => r.title.length));
for (const r of results) {
  console.log(`${r.ok ? "PRESENT" : "MISSING"}  ${r.id.padEnd(10)} ${r.title.padEnd(width)}  ${r.detail}`);
}
const missing = results.filter((r) => !r.ok).length;
console.log(`\n${results.length - missing}/${results.length} weaknesses confirmed live at ${BASE_URL}`);
process.exitCode = missing ? 1 : 0;
