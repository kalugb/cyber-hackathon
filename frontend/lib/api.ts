import { createBrowserClient } from "@supabase/ssr";

// Cookie-backed session, so the proxy sees the same login as the browser.
export const supabase = createBrowserClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY!,
);

const GH_KEY = "gh_token";

// Supabase only returns the GitHub token right after sign-in, so keep it for later API calls.
if (typeof window !== "undefined")
  supabase.auth.onAuthStateChange((_e, session) => {
    if (session?.provider_token) localStorage.setItem(GH_KEY, session.provider_token);
    if (!session) localStorage.removeItem(GH_KEY);
  });

export const hasGithubToken = () => !!localStorage.getItem(GH_KEY);

const redirectTo = () => `${location.origin}/auth/callback`;

export const signInWithGoogle = () => supabase.auth.signInWithOAuth({ provider: "google", options: { redirectTo: redirectTo() } });

// GitHub is also a login; its token (repo scope) is what lists/scans private repos.
export const signInWithGithub = () => supabase.auth.signInWithOAuth({ provider: "github", options: { redirectTo: redirectTo(), scopes: "repo" } });

export const signInWithEmail = (email: string, password: string) => supabase.auth.signInWithPassword({ email, password });

export const signUpWithEmail = (email: string, password: string) =>
  supabase.auth.signUp({ email, password, options: { emailRedirectTo: redirectTo() } });

// Link GitHub to a Google/email account to list/scan private repos.
export const linkGithub = () => supabase.auth.linkIdentity({ provider: "github", options: { redirectTo: redirectTo(), scopes: "repo" } });

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const { data } = await supabase.auth.getSession();
  const gh = localStorage.getItem(GH_KEY);
  const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL}${path}`, {
    ...init,
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${data.session?.access_token ?? ""}`,
      ...(gh ? { "x-github-token": gh } : {}),
      ...(init.headers as Record<string, string> | undefined), // e.g. content-type for a PDF upload
    },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error ?? `Request failed (${res.status})`);
  return body as T;
}
