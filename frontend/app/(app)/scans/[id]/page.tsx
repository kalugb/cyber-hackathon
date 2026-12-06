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
const color = (s: number) => (s >= 80 ? "text-ok" : s >= 50 ? "text-warn" : "text-bad");
const bar = (s: number) => (s >= 80 ? "bg-ok" : s >= 50 ? "bg-warn" : "bg-bad");

function Ring({ score }: { score: number }) {
  const r = 52, c = 2 * Math.PI * r;
  return (
    <div className={`relative size-32 shrink-0 ${color(score)}`} role="img" aria-label={`Score ${score} out of 100`}>
      <svg viewBox="0 0 120 120" className="size-full -rotate-90" aria-hidden="true">
        <circle cx="60" cy="60" r={r} fill="none" strokeWidth="10" className="stroke-slate-100" />
        <circle cx="60" cy="60" r={r} fill="none" strokeWidth="10" strokeLinecap="round" stroke="currentColor" strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)} className="transition-[stroke-dashoffset] duration-500" />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center"><span className="text-3xl font-bold leading-none">{score}<span className="block text-xs font-medium text-muted">/100</span></span></div>
    </div>
  );
}

const Spinner = () => <span className="inline-block size-4 animate-spin rounded-full border-2 border-current border-t-transparent" aria-hidden="true" />;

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
  if (error) return <p role="alert" className="page text-bad">{error}</p>;
  if (!data) return <p className="page flex items-center gap-2 text-muted"><Spinner /> Loading...</p>;
  const { scan } = data;
  const top = [...failed].sort((a, b) => b.weight * FACTOR[b.severity] - a.weight * FACTOR[a.severity] || a.rule_id.localeCompare(b.rule_id)).slice(0, 5);
  const passed = data.findings.filter((f) => f.status === "pass").length;

  return (
    <main className="page">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <Link href="/history" className="text-sm font-medium text-primary hover:underline">← Back</Link>
        <div role="group" aria-label="Language" className="flex overflow-hidden rounded-lg border border-line bg-surface text-sm">
          {(["en", "bm"] as const).map((l) => (
            <button key={l} onClick={() => setLang(l)} aria-pressed={lang === l} className={`min-h-11 px-4 font-medium ${lang === l ? "bg-primary text-white" : "text-ink hover:bg-primary-soft"}`}>{l === "en" ? "English" : "Bahasa Malaysia"}</button>
          ))}
        </div>
      </header>

      <h1 className="h1 break-all">{scan.url ?? scan.repo}</h1>

      {scan.status === "failed" && <p role="alert" className="rounded-lg bg-bad-soft p-4 text-bad">Scan failed: {scan.error}</p>}
      {(scan.status === "running" || scan.status === "queued") && <p className="flex items-center gap-3 rounded-lg bg-primary-soft p-4 text-primary-dark"><Spinner />{t.running}</p>}

      {scan.status === "done" && (
        <>
          <section className="card flex flex-col items-center gap-6 sm:flex-row sm:p-8">
            <Ring score={scan.score ?? 0} />
            <div className="flex-1 space-y-3 text-center sm:text-left">
              <h2 className="h2">{t.overall}</h2>
              <p className="flex flex-wrap justify-center gap-2 sm:justify-start"><span className="badge-ok">{passed} {t.pass}</span><span className={failed.length ? "badge-bad" : "badge-neutral"}>{failed.length} issues</span></p>
              <button onClick={() => download(scan.url ?? scan.repo ?? "scan", scan.score, data.findings, lang)} className="btn-ghost btn-sm">{t.download}</button>
            </div>
          </section>

          <h2 className="h2">{t.groups}</h2>
          <div className="grid gap-4 sm:grid-cols-3">
            {groupFindings(data.findings).map((g) => (
              <div key={g.key} className="card space-y-2">
                <p className="text-sm font-medium text-muted">{g.label}</p>
                <p className={`text-3xl font-bold ${color(g.score)}`}>{g.score}<span className="text-base font-medium text-muted">/100</span></p>
                <div className="h-2 overflow-hidden rounded-full bg-slate-100"><div className={`h-full rounded-full ${bar(g.score)}`} style={{ width: `${g.score}%` }} /></div>
                <p className="text-xs text-muted">{g.pass} {t.pass} · {g.fail} issues</p>
              </div>
            ))}
          </div>

          {scan.explain_error && <p className="rounded-lg bg-warn-soft p-3 text-sm text-warn">Plain-language explanations are unavailable right now ({scan.explain_error}). The technical findings below are still accurate.</p>}
          {explaining && <p className="flex items-center gap-2 text-sm text-muted"><Spinner /> Writing explanations...</p>}

          <h2 className="h2">{t.top}</h2>
          {top.length === 0 && <p className="rounded-lg bg-ok-soft p-4 text-ok">{t.none}</p>}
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
    <article className="card space-y-3">
      <div className="flex items-start justify-between gap-3">
        <h3 className="font-semibold text-ink">{n}. {ex ? ex[lang].summary : f.title}</h3>
        <span className={`badge-${f.severity}`}>{f.severity}</span>
      </div>
      <p className="font-mono text-xs text-muted">{f.title} · {f.ref}</p>
      {ex && (
        <>
          <p className="inline-block rounded-full bg-primary-soft px-3 py-1 text-sm font-medium text-primary-dark">{t.who[ex.who]}</p>
          <p className="text-sm"><b className="text-ink">{t.why}:</b> {ex[lang].consequence}</p>
          <div>
            <p className="text-sm font-semibold text-ink">{t.steps}</p>
            <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm">{ex[lang].steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
          </div>
        </>
      )}
      <details className="text-sm">
        <summary className="min-h-8 cursor-pointer font-medium text-primary">{t.evidence}</summary>
        <ul className="mt-1 list-disc break-all rounded-lg bg-slate-50 p-3 pl-8 font-mono text-xs">{f.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
      </details>

      {f.source === "repo" && (
        <div className="space-y-2">
          {!fix && <button disabled={busy} onClick={() => run(() => api(`/api/findings/${f.id}/fix`, { method: "POST" }))} className="btn-ghost btn-sm">{busy ? "..." : t.fix}</button>}
          {fix && <pre className="overflow-x-auto rounded-lg bg-ink p-4 font-mono text-xs text-slate-100">{fix.diff}</pre>}
          {fix && !fix.pr_url && (
            <button disabled={busy} onClick={() => confirm("This creates a new branch and a pull request in your repo. Nothing is merged automatically. Continue?") && run(() => api(`/api/fixes/${fix.id}/apply`, { method: "POST" }))} className="btn-primary btn-sm">{t.pr}</button>
          )}
          {fix?.pr_url && <a href={fix.pr_url} target="_blank" rel="noreferrer" className="break-all text-sm font-medium text-primary hover:underline">{fix.pr_url}</a>}
          {msg && <p role="alert" className="text-sm text-bad">{msg}</p>}
        </div>
      )}
    </article>
  );
}

export default function Page() {
  return <Suspense fallback={<p className="page text-muted">Loading...</p>}><Report /></Suspense>;
}
