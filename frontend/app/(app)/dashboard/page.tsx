"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { api, hasGithubToken, supabase } from "@/lib/api";

type Repo = { full_name: string; private: boolean };

export default function Dashboard() {
  const router = useRouter();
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
    <main className="page">
      <header>
        <h1 className="h1">New scan</h1>
        <p className="mt-1 text-sm text-muted">Check a shop website, a GitHub repo, or both.</p>
      </header>

      <form onSubmit={start} className="card space-y-5 sm:p-8">
        <label className="label">
          Shop address
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://myshop.com.my" className="input" />
        </label>
        <label className="label">
          GitHub repo <span className="font-normal text-muted">(optional)</span>
          <input value={repo} onChange={(e) => setRepo(e.target.value)} list="repos" placeholder="owner/name (public or your own private repo)" className="input" />
          <datalist id="repos">{repos.map((r) => <option key={r.full_name} value={r.full_name}>{r.private ? "private" : "public"}</option>)}</datalist>
        </label>
        {!ghReady && (
          <Link href="/settings" className="inline-block text-sm font-medium text-primary hover:underline">
            Connect GitHub to pick your private repos
          </Link>
        )}
        <label className="flex items-start gap-3 rounded-lg bg-primary-soft p-4 text-sm text-ink">
          <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} className="mt-0.5 size-5 shrink-0 accent-primary" />
          I own this site, or I am authorised to test it. I understand the scan makes a few extra requests to common file paths.
        </label>
        {error && <p role="alert" className="rounded-lg bg-bad-soft px-3 py-2 text-sm text-bad">{error}</p>}
        <button disabled={busy || !consent || (!url.trim() && !repo.trim())} className="btn-primary w-full sm:w-auto">
          {busy ? "Starting..." : "Scan"}
        </button>
      </form>

    </main>
  );
}
