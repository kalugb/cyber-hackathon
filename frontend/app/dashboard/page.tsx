"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { api, hasGithubToken, linkGithub, supabase } from "@/lib/api";

type Scan = { id: string; url: string | null; repo: string | null; status: string; score: number | null; created_at: string };
type Repo = { full_name: string; private: boolean };

export default function Dashboard() {
  const router = useRouter();
  const [scans, setScans] = useState<Scan[]>([]);
  const [repos, setRepos] = useState<Repo[]>([]);
  const [url, setUrl] = useState("");
  const [repo, setRepo] = useState("");
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [ghReady, setGhReady] = useState(false);

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => {
      if (!data.session) return router.replace("/");
      api<Scan[]>("/api/scans").then(setScans).catch((e) => setError(e.message));
      if (hasGithubToken()) {
        setGhReady(true);
        api<Repo[]>("/api/github/repos").then(setRepos).catch(() => setGhReady(false));
      }
    });
  }, [router]);

  async function start(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const { id } = await api<{ id: string }>("/api/scans", {
        method: "POST",
        body: JSON.stringify({ url: url.trim() || undefined, repo: repo.trim() || undefined, consent }),
      });
      router.push(`/scans/${id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto max-w-3xl space-y-8 p-6">
      <header className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">New scan</h1>
        <button className="text-sm text-slate-500 underline" onClick={() => supabase.auth.signOut().then(() => router.replace("/"))}>
          Sign out
        </button>
      </header>

      <form onSubmit={start} className="space-y-4 rounded-xl border bg-white p-5">
        <label className="block">
          <span className="text-sm font-medium">Shop address</span>
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://myshop.com.my" className="mt-1 w-full rounded-lg border p-2" />
        </label>
        <label className="block">
          <span className="text-sm font-medium">GitHub repo (optional)</span>
          <input value={repo} onChange={(e) => setRepo(e.target.value)} list="repos" placeholder="owner/name (public or your own private repo)" className="mt-1 w-full rounded-lg border p-2" />
          <datalist id="repos">{repos.map((r) => <option key={r.full_name} value={r.full_name}>{r.private ? "private" : "public"}</option>)}</datalist>
        </label>
        {!ghReady && (
          <button type="button" onClick={() => linkGithub()} className="text-sm text-blue-700 underline">
            Connect GitHub to pick your private repos
          </button>
        )}
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} className="mt-1" />
          I own this site, or I am authorised to test it. I understand the scan makes a few extra requests to common file paths.
        </label>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <button disabled={busy || !consent || (!url.trim() && !repo.trim())} className="rounded-lg bg-slate-900 px-5 py-2 font-medium text-white disabled:opacity-40">
          {busy ? "Starting..." : "Scan"}
        </button>
      </form>

      <section>
        <h2 className="mb-3 text-lg font-semibold">History</h2>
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
      </section>
    </main>
  );
}
