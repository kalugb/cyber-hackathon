"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

type Status = "pending" | "approved" | "rejected";
type PolicyRule = {
  id: string; rule_id: string; title: string; source_doc: string; source_page: number; source_quote: string;
  check_type: "automated" | "manual"; check_text: string; severity: string; status: Status; compiled: unknown; skip_reason: string | null;
};

export default function Policies() {
  const [rules, setRules] = useState<PolicyRule[]>([]);
  const [name, setName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  const load = () => api<PolicyRule[]>("/api/policies").then(setRules).catch((e) => setError(e.message));
  useEffect(() => void load(), []);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    setBusy(true); setError(""); setMsg("");
    try {
      const r = await api<{ added: number; rejected: number }>(`/api/policies?name=${encodeURIComponent(name)}`, {
        method: "POST", headers: { "content-type": "application/pdf" }, body: file,
      });
      setMsg(`${r.added} rules added for review, ${r.rejected} dropped by validation.`);
      setFile(null); setName("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const setStatus = (id: string, status: Status) =>
    api<{ compiled: unknown; skip_reason: string | null }>(`/api/policies/${id}`, { method: "PATCH", body: JSON.stringify({ status }) })
      .then((r) => setRules((rs) => rs.map((x) => (x.id === id ? { ...x, status, compiled: r.compiled, skip_reason: r.skip_reason } : x))))
      .catch((e) => setError(e.message));

  return (
    <section className="space-y-4">
      <h2 className="h2">Your policies</h2>
      <form onSubmit={add} className="card space-y-4">
        <label className="label">
          Policy name
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Privacy Policy 2026" className="input" />
        </label>
        <label className="label">
          PDF file
          <input required type="file" accept="application/pdf" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="mt-1.5 block w-full cursor-pointer text-sm font-normal text-muted file:mr-3 file:h-11 file:cursor-pointer file:rounded-lg file:border-0 file:bg-primary-soft file:px-4 file:font-semibold file:text-primary-dark hover:file:bg-sky-100" />
        </label>
        <button disabled={busy || !file || !name.trim()} className="btn-primary">
          {busy ? "Reading policy, this can take a few minutes…" : "Add policy"}
        </button>
        {msg && <p role="status" className="rounded-lg bg-ok-soft px-3 py-2 text-sm text-ok">{msg}</p>}
        {error && <p role="alert" className="rounded-lg bg-bad-soft px-3 py-2 text-sm text-bad">{error}</p>}
      </form>
      <p className="text-sm text-muted">
        Rules are drafted by an AI from your PDF. Check each quote against your document, then approve or reject it.
        {" "}Approved rules the scanner can test run on your next scan. The rest are listed with the reason.
      </p>
      <ul className="space-y-4">
        {rules.length === 0 && <li className="text-muted">No policies added yet.</li>}
        {rules.map((r) => (
          <li key={r.id} className="card space-y-2">
            <div className="flex items-center justify-between gap-3">
              <h3 className="font-semibold text-ink">{r.title}</h3>
              <span className="flex shrink-0 gap-2">
                <span className="badge-neutral">{r.severity}</span>
                <span className={r.status === "approved" ? "badge-ok" : r.status === "rejected" ? "badge-bad" : "badge-medium"}>{r.status}</span>
              </span>
            </div>
            <blockquote className="border-l-4 border-primary-soft pl-3 text-sm text-muted">“{r.source_quote}” <span className="text-xs">(page {r.source_page})</span></blockquote>
            <p className="text-sm"><span className="font-medium text-ink">Check ({r.check_type}):</span> {r.check_text}</p>
            <p className="font-mono text-xs text-muted">{r.rule_id} · {r.source_doc}</p>
            {r.status === "approved" && (
              <p className={`text-sm ${r.compiled ? "text-ok" : "text-warn"}`}>
                {r.compiled ? "Used in scans." : `Not used in scans: ${r.skip_reason ?? "no check prepared"}.`}
              </p>
            )}
            <div className="flex gap-2">
              {r.status !== "approved" && <button onClick={() => setStatus(r.id, "approved")} className="btn-primary btn-sm">Approve</button>}
              {r.status !== "rejected" && <button onClick={() => setStatus(r.id, "rejected")} className="btn-ghost btn-sm">Reject</button>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
