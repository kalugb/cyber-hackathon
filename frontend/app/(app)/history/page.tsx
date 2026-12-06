"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api } from "@/lib/api";

type Scan = { id: string; url: string | null; repo: string | null; status: string; score: number | null; created_at: string };

export default function History() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api<Scan[]>("/api/scans").then(setScans).catch((e) => setError(e.message));
  }, []);

  return (
    <main className="page">
      <h1 className="h1">Scan history</h1>
      {error && <p role="alert" className="rounded-lg bg-bad-soft px-3 py-2 text-sm text-bad">{error}</p>}
      <ul className="card divide-y divide-line overflow-hidden p-0">
        {scans.length === 0 && <li className="p-6 text-center text-muted">No scans yet. <Link href="/dashboard" className="font-medium text-primary hover:underline">Start your first scan</Link>.</li>}
        {scans.map((s) => (
          <li key={s.id}>
            <Link href={`/scans/${s.id}`} className="flex min-h-14 flex-wrap items-center justify-between gap-2 p-4 transition-colors duration-200 hover:bg-primary-soft">
              <span className="min-w-0 truncate font-medium text-ink">{s.url ?? s.repo}</span>
              <span className="flex items-center gap-3 text-sm text-muted">
                <span className={s.status === "done" ? "badge-ok" : s.status === "failed" ? "badge-bad" : "badge-neutral"}>{s.status === "done" ? `Score ${s.score}` : s.status}</span>
                {new Date(s.created_at).toLocaleString()}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </main>
  );
}
