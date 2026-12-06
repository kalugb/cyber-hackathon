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
    <main className="max-w-3xl space-y-6 p-6">
      <h1 className="text-2xl font-bold">Scan history</h1>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      <ul className="divide-y rounded-xl border bg-white">
        {scans.length === 0 && <li className="p-4 text-slate-500">No scans yet.</li>}
        {scans.map((s) => (
          <li key={s.id}>
            <Link href={`/scans/${s.id}`} className="flex items-center justify-between p-4 hover:bg-slate-50">
              <span className="truncate">{s.url ?? s.repo}</span>
              <span className="text-sm text-slate-500">{s.status === "done" ? `Score ${s.score}` : s.status} · {new Date(s.created_at).toLocaleString()}</span>
            </Link>
          </li>
        ))}
      </ul>
    </main>
  );
}
