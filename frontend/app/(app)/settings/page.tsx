"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { hasGithubToken, linkGithub, supabase } from "@/lib/api";

export default function Settings() {
  const router = useRouter();
  const [user, setUser] = useState<{ email?: string; name?: string } | null>(null);
  const [gh, setGh] = useState(false);
  const [linked, setLinked] = useState(false);

  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => {
      setUser({ email: data.user?.email, name: data.user?.user_metadata?.full_name });
      setGh(hasGithubToken());
      setLinked(!!data.user?.identities?.some((i) => i.provider === "github"));
    });
  }, []);

  return (
    <main className="page">
      <h1 className="h1">Settings</h1>

      <section className="card space-y-3">
        <h2 className="h2">Account</h2>
        <p className="text-sm text-muted">{user ? `${user.name ?? ""} ${user.email ?? ""}`.trim() : "Loading..."}</p>
        <button className="btn-ghost btn-sm" onClick={() => supabase.auth.signOut().then(() => router.replace("/"))}>
          Sign out
        </button>
      </section>

      <section className="card space-y-3">
        <h2 className="h2">GitHub</h2>
        <p className="text-sm text-muted">
          {gh ? "Connected in this browser." : linked ? "Linked, but no token in this browser. Sign out and sign in with GitHub again." : "Not connected. Connect to pick your private repos."}
        </p>
        {!gh && !linked && (
          <button onClick={() => linkGithub()} className="btn-primary btn-sm">
            Connect GitHub
          </button>
        )}
      </section>
    </main>
  );
}
