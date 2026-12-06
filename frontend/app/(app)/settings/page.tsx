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
    <main className="max-w-3xl space-y-6 p-6">
      <h1 className="text-2xl font-bold">Settings</h1>

      <section className="space-y-3 rounded-xl border bg-white p-5">
        <h2 className="font-semibold">Account</h2>
        <p className="text-sm text-slate-600">{user ? `${user.name ?? ""} ${user.email ?? ""}`.trim() : "Loading..."}</p>
        <button className="text-sm text-slate-500 underline" onClick={() => supabase.auth.signOut().then(() => router.replace("/"))}>
          Sign out
        </button>
      </section>

      <section className="space-y-3 rounded-xl border bg-white p-5">
        <h2 className="font-semibold">GitHub</h2>
        <p className="text-sm text-slate-600">
          {gh ? "Connected in this browser." : linked ? "Linked, but no token in this browser. Sign out and sign in with GitHub again." : "Not connected. Connect to pick your private repos."}
        </p>
        {!gh && !linked && (
          <button onClick={() => linkGithub()} className="text-sm text-blue-700 underline">
            Connect GitHub
          </button>
        )}
      </section>
    </main>
  );
}
