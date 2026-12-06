"use client";
import { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { api } from "@/lib/api";
import { buildHtml, FACTOR, groupFindings, type Finding } from "@/lib/report";

type Lang = "en" | "bm";
type Data = {
  scan: { status: "queued" | "running" | "done" | "failed"; score: number | null; url: string | null; repo: string | null; error: string | null; explain_error: string | null };
  findings: Finding[];
};

const T = {
  en: { groups: "Results by area", overall: "Overall result", download: "Download HTML report", top: "Top risks to fix first", who: { you: "You can do this", developer: "Ask your developer", host: "Ask your web host" }, why: "Why it matters", steps: "What to do", evidence: "What we found", pass: "checks passed", fix: "Generate code fix", pr: "Open pull request", running: "Scanning your site... this takes under a minute.", none: "No problems found. Nice work." },
  bm: { groups: "Keputusan mengikut bahagian", overall: "Keputusan keseluruhan", download: "Muat turun laporan HTML", top: "Risiko utama untuk dibaiki dahulu", who: { you: "Anda boleh buat sendiri", developer: "Minta pembangun anda", host: "Minta penyedia hosting anda" }, why: "Mengapa ia penting", steps: "Apa yang perlu dibuat", evidence: "Apa yang kami jumpa", pass: "semakan lulus", fix: "Jana pembaikan kod", pr: "Buka pull request", running: "Sedang mengimbas laman anda... kurang seminit.", none: "Tiada masalah ditemui. Syabas." },
};
const color = (s: number) => (s >= 80 ? "text-green-600" : s >= 50 ? "text-amber-500" : "text-red-600");

function download(target: string, score: number | null, findings: Finding[], lang: Lang) {
  const url = URL.createObjectURL(new Blob([buildHtml(target, score, findings, lang)], { type: "text/html" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: `scan-${target.replace(/[^a-z0-9]+/gi, "-").slice(0, 60)}-${new Date().toISOString().slice(0, 10)}.html` });
  a.click();
  URL.revokeObjectURL(url);
}

function Report() {
  const { id } = useParams<{ id: string }>();
  const [data, setData] = useState<Data | null>(null);
  const [lang, setLang] = useState<Lang>("en");
  const [error, setError] = useState("");
  const [waitedMs, setWaitedMs] = useState(0);

  const load = useCallback(() => api<Data>(`/api/scans/${id}`).then(setData).catch((e) => setError(e.message)), [id]);

  const failed = data?.findings.filter((f) => f.status === "fail") ?? [];
  const explaining = data?.scan.status === "done" && !data.scan.explain_error && failed.some((f) => !f.explanation) && waitedMs < 90_000;
  const polling = !data || data.scan.status === "queued" || data.scan.status === "running" || explaining;

  useEffect(() => {
    if (!polling || error) return;
    const t = setTimeout(() => { setWaitedMs((w) => w + 2000); load(); }, 2000);
    return () => clearTimeout(t);
  }, [polling, error, load, data]);

  const t = T[lang];
  if (error) return <p role="alert" className="p-6 text-red-600">{error}</p>;
  if (!data) return <p className="p-6">Loading...</p>;
  const { scan } = data;
  const top = [...failed].sort((a, b) => b.weight * FACTOR[b.severity] - a.weight * FACTOR[a.severity] || a.rule_id.localeCompare(b.rule_id)).slice(0, 5);

  return (
    <main className="max-w-3xl space-y-6 p-6">
      <header className="flex items-center justify-between">
        <Link href="/history" className="text-sm text-slate-500 underline">Back</Link>
        <div role="group" aria-label="Language" className="flex overflow-hidden rounded-lg border text-sm">
          {(["en", "bm"] as const).map((l) => (
            <button key={l} onClick={() => setLang(l)} aria-pressed={lang === l} className={`px-3 py-1 ${lang === l ? "bg-slate-900 text-white" : "bg-white"}`}>{l === "en" ? "English" : "Bahasa Malaysia"}</button>
          ))}
        </div>
      </header>

      <h1 className="truncate text-xl font-semibold">{scan.url ?? scan.repo}</h1>

      {scan.status === "failed" && <p role="alert" className="rounded-lg bg-red-50 p-4 text-red-700">Scan failed: {scan.error}</p>}
      {(scan.status === "running" || scan.status === "queued") && <p className="rounded-lg bg-blue-50 p-4 text-blue-800">{t.running}</p>}

      {scan.status === "done" && (
        <>
          <button onClick={() => download(scan.url ?? scan.repo ?? "scan", scan.score, data.findings, lang)} className="rounded-lg border px-3 py-1 text-sm">{t.download}</button>

          <h2 className="text-lg font-semibold">{t.groups}</h2>
          <div className="grid gap-3 sm:grid-cols-3">
            {groupFindings(data.findings).map((g) => (
              <div key={g.key} className="rounded-xl border bg-white p-4">
                <p className="text-sm text-slate-500">{g.label}</p>
                <p className={`text-3xl font-bold ${color(g.score)}`}>{g.score}<span className="text-base text-slate-400">/100</span></p>
                <p className="text-xs text-slate-600">{g.pass} {t.pass} · {g.fail} issues</p>
              </div>
            ))}
          </div>

          <h2 className="text-lg font-semibold">{t.overall}</h2>
          <div className="flex items-center gap-6 rounded-xl border bg-white p-5">
            <div className={`text-6xl font-bold ${color(scan.score ?? 0)}`}>{scan.score}<span className="text-2xl text-slate-400">/100</span></div>
            <p className="text-slate-600">{data.findings.filter((f) => f.status === "pass").length} {t.pass} · {failed.length} issues</p>
          </div>
          {scan.explain_error && <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-800">Plain-language explanations are unavailable right now ({scan.explain_error}). The technical findings below are still accurate.</p>}
          {explaining && <p className="text-sm text-slate-500">Writing explanations...</p>}

          <h2 className="text-lg font-semibold">{t.top}</h2>
          {top.length === 0 && <p>{t.none}</p>}
          {top.map((f, i) => <FindingCard key={f.id} n={i + 1} f={f} lang={lang} onChange={load} />)}
        </>
      )}
    </main>
  );
}

function FindingCard({ n, f, lang, onChange }: { n: number; f: Finding; lang: Lang; onChange: () => void }) {
  const t = T[lang];
  const ex = f.explanation;
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const fix = f.fixes[0];

  async function run(fn: () => Promise<unknown>) {
    setBusy(true); setMsg("");
    try { await fn(); onChange(); } catch (e) { setMsg((e as Error).message); }
    setBusy(false);
  }

  return (
    <article className="space-y-3 rounded-xl border bg-white p-5">
      <div className="flex items-start justify-between gap-3">
        <h3 className="font-semibold">{n}. {ex ? ex[lang].summary : f.title}</h3>
        <span className="shrink-0 rounded-full bg-slate-100 px-2 py-0.5 text-xs uppercase">{f.severity}</span>
      </div>
      <p className="text-xs text-slate-500">{f.title} · {f.ref}</p>
      {ex && (
        <>
          <p className="text-sm font-medium text-blue-800">{t.who[ex.who]}</p>
          <p className="text-sm"><b>{t.why}:</b> {ex[lang].consequence}</p>
          <div>
            <p className="text-sm font-medium">{t.steps}</p>
            <ol className="mt-1 list-none space-y-1 text-sm">{ex[lang].steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
          </div>
        </>
      )}
      <details className="text-sm">
        <summary className="cursor-pointer text-slate-500">{t.evidence}</summary>
        <ul className="mt-1 list-disc pl-5 break-all font-mono text-xs">{f.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
      </details>

      {f.source === "repo" && (
        <div className="space-y-2">
          {!fix && <button disabled={busy} onClick={() => run(() => api(`/api/findings/${f.id}/fix`, { method: "POST" }))} className="rounded-lg border px-3 py-1 text-sm disabled:opacity-40">{busy ? "..." : t.fix}</button>}
          {fix && <pre className="overflow-x-auto rounded bg-slate-900 p-3 text-xs text-slate-100">{fix.diff}</pre>}
          {fix && !fix.pr_url && (
            <button disabled={busy} onClick={() => confirm("This creates a new branch and a pull request in your repo. Nothing is merged automatically. Continue?") && run(() => api(`/api/fixes/${fix.id}/apply`, { method: "POST" }))} className="rounded-lg bg-slate-900 px-3 py-1 text-sm text-white disabled:opacity-40">{t.pr}</button>
          )}
          {fix?.pr_url && <a href={fix.pr_url} target="_blank" rel="noreferrer" className="text-sm text-blue-700 underline">{fix.pr_url}</a>}
          {msg && <p role="alert" className="text-sm text-red-600">{msg}</p>}
        </div>
      )}
    </article>
  );
}

export default function Page() {
  return <Suspense fallback={<p className="p-6">Loading...</p>}><Report /></Suspense>;
}
