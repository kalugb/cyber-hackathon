"use client";
import { useState, type FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { signInWithEmail, signInWithGithub, signInWithGoogle, signUpWithEmail } from "@/lib/api";

const btn = "rounded-lg bg-slate-900 px-5 py-2.5 font-medium text-white hover:bg-slate-700 disabled:opacity-50";
const oauth = "flex items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 hover:bg-slate-50";
const input = "mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-normal focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10";

const GoogleIcon = () => (
  <svg viewBox="0 0 24 24" className="size-5" aria-hidden="true">
    <path fill="#4285F4" d="M23.5 12.3c0-.8-.1-1.6-.2-2.3H12v4.5h6.5a5.6 5.6 0 0 1-2.4 3.6v3h3.9c2.3-2.1 3.5-5.2 3.5-8.8Z" />
    <path fill="#34A853" d="M12 24c3.2 0 6-1.1 7.9-2.9l-3.9-3c-1.1.7-2.5 1.2-4 1.2-3.1 0-5.7-2.1-6.6-4.9H1.4v3.1A12 12 0 0 0 12 24Z" />
    <path fill="#FBBC05" d="M5.4 14.4a7.2 7.2 0 0 1 0-4.8V6.5H1.4a12 12 0 0 0 0 11l4-3.1Z" />
    <path fill="#EA4335" d="M12 4.8c1.8 0 3.3.6 4.6 1.8l3.4-3.4A12 12 0 0 0 1.4 6.5l4 3.1C6.3 6.9 8.9 4.8 12 4.8Z" />
  </svg>
);

const GithubIcon = () => (
  <svg viewBox="0 0 24 24" className="size-5" fill="currentColor" aria-hidden="true">
    <path d="M12 .3a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.4-1.8-1.4-1.8-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.5.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0c2.3-1.5 3.3-1.2 3.3-1.2.7 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .3Z" />
  </svg>
);

function LoginForm() {
  const router = useRouter();
  const [signUp, setSignUp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(useSearchParams().get("error") ?? "");

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const [email, password] = [String(f.get("email")), String(f.get("password"))];
    setBusy(true);
    setMsg("");
    const { data, error } = await (signUp ? signUpWithEmail : signInWithEmail)(email, password);
    setBusy(false);
    if (error) return setMsg(error.message);
    if (data.session) router.replace("/dashboard");
    else setMsg("Check your email to confirm your account.");
  }

  return (
    <div className="flex w-full max-w-sm flex-col gap-4 rounded-2xl border border-slate-200 bg-white p-6 text-left shadow-sm">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <label className="text-sm font-medium">
          Email
          <input name="email" type="email" required autoComplete="email" className={input} />
        </label>
        <label className="text-sm font-medium">
          Password
          <input name="password" type="password" required minLength={6} autoComplete={signUp ? "new-password" : "current-password"} className={input} />
        </label>
        {msg && <p role="alert" className="text-sm text-red-700">{msg}</p>}
        <button disabled={busy} className={btn}>{signUp ? "Create account" : "Sign in"}</button>
        <button type="button" onClick={() => setSignUp(!signUp)} className="text-center text-sm text-slate-600 hover:underline">
          {signUp ? "Have an account? Sign in" : "New here? Create an account"}
        </button>
      </form>
      <div className="flex items-center gap-3 text-xs uppercase text-slate-400">
        <span className="h-px flex-1 bg-slate-200" />
        or
        <span className="h-px flex-1 bg-slate-200" />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <button onClick={() => signInWithGoogle()} className={oauth}><GoogleIcon />Google</button>
        <button onClick={() => signInWithGithub()} className={oauth}><GithubIcon />GitHub</button>
      </div>
    </div>
  );
}

export default function Home() {
  return (
    <main className="mx-auto flex min-h-screen max-w-2xl flex-col items-center justify-center gap-6 p-6 text-center">
      <h1 className="text-4xl font-bold">Is your online shop safe for customer data?</h1>
      <p className="text-lg text-slate-600">
        Enter your shop address (and optionally your GitHub code). We check it against Malaysia&apos;s PDPA and the OWASP
        security list, then explain what is wrong in plain English or Bahasa Malaysia, with steps to fix it.
      </p>
      <Suspense>
        <LoginForm />
      </Suspense>
      <p className="text-sm text-slate-500">Not legal advice or a compliance certificate. Only scan sites you own or are authorised to test.</p>
    </main>
  );
}
