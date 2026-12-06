export type Text = { summary: string; consequence: string; steps: string[] };
export type Fix = { id: string; diff: string; pr_url: string | null };
export type Finding = {
  id: string; rule_id: string; source: "url" | "repo"; status: "pass" | "fail"; severity: "low" | "medium" | "high" | "critical";
  weight: number; evidence: string[]; title?: string; ref?: string; tool?: string | null; fixes: Fix[];
  explanation: { who: "you" | "developer" | "host"; en: Text; bm: Text } | null;
};
export type Group = { key: string; label: string; score: number; pass: number; fail: number; findings: Finding[] };

export const FACTOR = { low: 0.5, medium: 1, high: 1.5, critical: 2 };
const pts = (f: Finding) => f.weight * FACTOR[f.severity];

/** Same formula as backend/src/engine.ts score(): weighted share of passed rules. Keep both in sync. */
export function scoreOf(fs: Finding[]): number {
  const total = fs.reduce((s, f) => s + pts(f), 0);
  if (!total) return 100;
  return Math.round(100 * (1 - fs.filter((f) => f.status === "fail").reduce((s, f) => s + pts(f), 0) / total));
}

const GROUPS = [
  { key: "web", label: "Website", of: (f: Finding) => f.source === "url" },
  { key: "rules", label: "Repo rules", of: (f: Finding) => f.source === "repo" && !f.tool },
  { key: "tools", label: "Repo tools", of: (f: Finding) => f.source === "repo" && !!f.tool },
];

export function groupFindings(fs: Finding[]): Group[] {
  return GROUPS.map((g) => {
    const findings = fs.filter(g.of);
    return { key: g.key, label: g.label, score: scoreOf(findings), pass: findings.filter((f) => f.status === "pass").length, fail: findings.filter((f) => f.status === "fail").length, findings };
  }).filter((g) => g.findings.length);
}

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const bi = (en: string, bm: string) => `<span class="en">${esc(en)}</span><span class="bm">${esc(bm)}</span>`;

function card(f: Finding): string {
  const ex = f.explanation;
  const lang = (l: "en" | "bm") => (ex ? `<div class="${l}"><p>${esc(ex[l].summary)}</p><p><b>${l === "en" ? "Why it matters" : "Mengapa ia penting"}:</b> ${esc(ex[l].consequence)}</p><ol>${ex[l].steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol></div>` : "");
  return `<article class="card ${f.status}" id="f-${esc(f.id)}"><h4>${esc(f.title ?? f.rule_id)} <span class="sev ${f.severity}">${f.severity}</span> <span class="st">${f.status}</span></h4>
<p class="mut">${esc(f.rule_id)} · ${esc(f.ref)}${f.tool ? ` · ${esc(f.tool)}` : ""}</p>${lang("en")}${lang("bm")}
${f.evidence.length ? `<details><summary>${bi("Evidence", "Bukti")}</summary><ul class="mono">${f.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></details>` : ""}
${f.fixes[0] ? `<details><summary>${bi("Suggested fix", "Pembaikan dicadangkan")}</summary><pre>${esc(f.fixes[0].diff)}</pre></details>` : ""}</article>`;
}

const list = (fs: Finding[]) => {
  const fail = fs.filter((f) => f.status === "fail").sort((a, b) => pts(b) - pts(a) || a.rule_id.localeCompare(b.rule_id));
  const pass = fs.filter((f) => f.status === "pass");
  return `${fail.map(card).join("") || `<p>${bi("No problems found.", "Tiada masalah ditemui.")}</p>`}${pass.length ? `<details><summary>${bi(`Passed checks (${pass.length})`, `Semakan lulus (${pass.length})`)}</summary>${pass.map(card).join("")}</details>` : ""}`;
};

/** One self-contained file: inline CSS/JS, tabs per group, both languages behind a toggle. All text is escaped. */
export function buildHtml(target: string, score: number | null, findings: Finding[], lang: "en" | "bm" = "en"): string {
  const groups = groupFindings(findings);
  const total = score ?? scoreOf(findings);
  const tabs = [
    { id: "summary", label: bi("Summary", "Ringkasan"), body: `<div class="big" style="--p:${total};--c:${total >= 80 ? "var(--ok)" : total >= 50 ? "var(--warn)" : "var(--bad)"}"><span>${total}<small>/100</small></span></div>
<table><tr><th>${bi("Group", "Kumpulan")}</th><th>${bi("Score", "Skor")}</th><th>${bi("Passed", "Lulus")}</th><th>${bi("Failed", "Gagal")}</th></tr>
${groups.map((g) => `<tr><td><a href="#${g.key}" data-tab="${g.key}">${esc(g.label)}</a></td><td>${g.score}</td><td>${g.pass}</td><td>${g.fail}</td></tr>`).join("")}</table>` },
    ...groups.map((g) => ({ id: g.key, label: `${esc(g.label)} (${g.score})`, body: list(g.findings) })),
    { id: "all", label: bi("All findings", "Semua dapatan"), body: list(findings) },
  ];
  return `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Scan report - ${esc(target)}</title>
<style>:root{--ink:#0c4a6e;--body:#1e293b;--muted:#475569;--line:#d5e3ee;--pri:#0369a1;--soft:#e0f2fe;--ok:#15803d;--warn:#b45309;--bad:#b91c1c}*{box-sizing:border-box}body{margin:0;font:15px/1.5 ui-sans-serif,system-ui,sans-serif;color:var(--body);background:#f4f8fb;display:flex;min-height:100vh}nav{width:240px;background:#fff;border-right:1px solid var(--line);padding:20px 12px;position:sticky;top:0;height:100vh}nav .t{color:var(--ink);font-weight:700;margin:0 8px 16px;word-break:break-all}nav a{display:block;color:var(--muted);padding:10px 12px;border-radius:8px;text-decoration:none;font-weight:500}nav a:hover{background:#f1f5f9}nav a.on{background:var(--soft);color:#075985}main{flex:1;padding:32px;max-width:900px}
.tab{display:none}.tab.on{display:block}.card{background:#fff;border:1px solid var(--line);border-left:4px solid var(--bad);border-radius:12px;padding:16px 20px;margin:14px 0;box-shadow:0 1px 2px rgb(12 74 110/.06)}.card.pass{border-left-color:var(--ok)}.card h4{margin:0 0 4px;color:var(--ink)}.mut{color:var(--muted);font-size:12px}.mono,pre{font:12px ui-monospace,monospace;word-break:break-all}pre{background:var(--ink);color:#e2e8f0;padding:12px;border-radius:8px;overflow:auto}
.sev,.st{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;background:#f1f5f9;color:var(--muted);padding:2px 10px;border-radius:99px}.sev.low{background:var(--soft);color:#075985}.sev.medium{background:#fef3c7;color:var(--warn)}.sev.critical,.sev.high{background:#fee2e2;color:var(--bad)}.big{display:grid;place-items:center;width:150px;height:150px;border-radius:50%;background:conic-gradient(var(--c) calc(var(--p)*1%),#e2e8f0 0);position:relative;font-size:44px;font-weight:700;color:var(--c);margin-bottom:24px}.big::before{content:"";position:absolute;inset:12px;background:#f4f8fb;border-radius:50%}.big span{position:relative}.big small{font-size:16px;color:var(--muted)}table{border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden}td,th{border-bottom:1px solid var(--line);padding:10px 16px;text-align:left}th{color:var(--ink);background:var(--soft)}a{color:var(--pri)}details{margin:8px 0}summary{cursor:pointer;color:var(--pri);font-weight:500}
body[data-lang=en] .bm,body[data-lang=bm] .en{display:none}button{margin:16px 8px 0;padding:8px 14px;border:1px solid var(--line);background:#fff;color:var(--ink);border-radius:8px;font-weight:600;cursor:pointer}@media(max-width:700px){body{flex-direction:column}nav{width:auto;height:auto;position:static;border-right:0;border-bottom:1px solid var(--line)}main{padding:16px}}@media print{nav{display:none}.tab{display:block}}</style></head>
<body data-lang="${lang}"><nav><div class="t">${esc(target)}</div>${tabs.map((t) => `<a href="#${t.id}" data-tab="${t.id}">${t.label}</a>`).join("")}<button id="lg">EN / BM</button></nav>
<main>${tabs.map((t) => `<section class="tab" id="${t.id}">${t.body}</section>`).join("")}</main>
<script>const show=id=>{const t=document.getElementById(id)?document.getElementById(id):document.getElementById("summary");document.querySelectorAll(".tab").forEach(e=>e.classList.toggle("on",e===t));document.querySelectorAll("nav a").forEach(a=>a.classList.toggle("on",a.dataset.tab===t.id))};
addEventListener("hashchange",()=>show(location.hash.slice(1)));show(location.hash.slice(1));
document.getElementById("lg").onclick=()=>{const b=document.body;b.dataset.lang=b.dataset.lang==="en"?"bm":"en"};</script></body></html>`;
}
