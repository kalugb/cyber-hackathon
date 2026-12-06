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
      <h2 className="text-xl font-semibold">Your policies</h2>
      <form onSubmit={add} className="space-y-3 rounded-xl border bg-white p-5">
        <label className="block text-sm font-medium">
          Policy name
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Privacy Policy 2026"
            className="mt-1 block w-full rounded-lg border px-3 py-2 font-normal" />
        </label>
        <label className="block text-sm font-medium">
          PDF file
          <input required type="file" accept="application/pdf" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="mt-1 block text-sm font-normal" />
        </label>
        <button disabled={busy || !file || !name.trim()} className="rounded-lg bg-slate-900 px-4 py-2 text-sm text-white disabled:opacity-50">
          {busy ? "Reading policy, this can take a few minutes…" : "Add policy"}
        </button>
        {msg && <p role="status" className="text-sm text-green-700">{msg}</p>}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      </form>
      <p className="text-sm text-slate-500">
        Rules are drafted by an AI from your PDF. Check each quote against your document, then approve or reject it.
        {" "}Approved rules the scanner can test run on your next scan. The rest are listed with the reason.
      </p>
      <ul className="space-y-4">
        {rules.length === 0 && <li className="text-slate-500">No policies added yet.</li>}
        {rules.map((r) => (
          <li key={r.id} className="space-y-2 rounded-xl border bg-white p-5">
            <div className="flex items-center justify-between gap-3">
              <h3 className="font-semibold">{r.title}</h3>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs">{r.severity} · {r.status}</span>
            </div>
            <blockquote className="border-l-4 pl-3 text-sm text-slate-600">“{r.source_quote}” <span className="text-xs">(page {r.source_page})</span></blockquote>
            <p className="text-sm"><span className="font-medium">Check ({r.check_type}):</span> {r.check_text}</p>
            <p className="text-xs text-slate-500">{r.rule_id} · {r.source_doc}</p>
            {r.status === "approved" && (
              <p className={`text-sm ${r.compiled ? "text-green-700" : "text-amber-700"}`}>
                {r.compiled ? "Used in scans." : `Not used in scans: ${r.skip_reason ?? "no check prepared"}.`}
              </p>
            )}
            <div className="flex gap-2">
              {r.status !== "approved" && <button onClick={() => setStatus(r.id, "approved")} className="rounded-lg border px-3 py-1 text-sm">Approve</button>}
              {r.status !== "rejected" && <button onClick={() => setStatus(r.id, "rejected")} className="rounded-lg border px-3 py-1 text-sm">Reject</button>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
