"use client";
import { signInWithGoogle } from "@/lib/api";

export default function Home() {
  return (
    <main className="mx-auto flex min-h-screen max-w-2xl flex-col justify-center gap-6 p-6">
      <h1 className="text-4xl font-bold">Is your online shop safe for customer data?</h1>
      <p className="text-lg text-slate-600">
        Enter your shop address (and optionally your GitHub code). We check it against Malaysia&apos;s PDPA and the OWASP
        security list, then explain what is wrong in plain English or Bahasa Malaysia, with steps to fix it.
      </p>
      <button
        onClick={() => signInWithGoogle()}
        className="w-fit rounded-lg bg-slate-900 px-5 py-3 font-medium text-white hover:bg-slate-700"
      >
        Sign in with Google
      </button>
      <p className="text-sm text-slate-500">Not legal advice or a compliance certificate. Only scan sites you own or are authorised to test.</p>
    </main>
  );
}
