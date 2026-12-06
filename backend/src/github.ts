import type { RepoEvidence } from "./engine.js";

const API = "https://api.github.com";
const MAX_FILES = 60;
const MAX_FILE_BYTES = 100_000;
const TEXT = /\.(tsx?|jsx?|mjs|cjs|py|php|rb|java|go|html|vue|svelte|json)$/i;
const SKIP = /(^|\/)(node_modules|vendor|dist|build|\.next|\.git)\/|(package-lock|yarn\.lock|pnpm-lock)|\.min\.|\.(test|spec)\./i;

async function gh(path: string, token: string | undefined, init: RequestInit = {}, raw = false) {
  const res = await fetch(`${API}${path}`, {
    ...init,
    headers: {
      accept: raw ? "application/vnd.github.raw+json" : "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      "user-agent": "ComplianceScanner",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(init.body ? { "content-type": "application/json" } : {}),
    },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw Object.assign(new Error(`GitHub ${res.status} on ${path.split("?")[0]}`), { ghStatus: res.status });
  return raw ? res.text() : res.json();
}

export const validRepo = (s: string) => /^[\w.-]+\/[\w.-]+$/.test(s);

export async function listRepos(token: string) {
  const repos = (await gh("/user/repos?per_page=100&sort=pushed&affiliation=owner", token)) as any[];
  return repos.map((r) => ({ full_name: r.full_name as string, private: r.private as boolean, default_branch: r.default_branch as string }));
}

export async function getFile(fullName: string, path: string, token?: string) {
  return gh(`/repos/${fullName}/contents/${path.split("/").map(encodeURIComponent).join("/")}`, token, {}, true) as Promise<string>;
}

export async function collectRepo(fullName: string, token?: string): Promise<RepoEvidence> {
  if (!validRepo(fullName)) throw new Error("Invalid repo name, expected owner/name");
  const tree = (await gh(`/repos/${fullName}/git/trees/HEAD?recursive=1`, token)) as { tree: { path: string; type: string; size?: number }[] };
  const blobs = tree.tree.filter((t) => t.type === "blob");
  const paths = blobs.map((b) => b.path);
  // Never download .env contents: the path alone is the finding, and we avoid pulling live secrets.
  const picked = blobs
    .filter((b) => TEXT.test(b.path) && !SKIP.test(b.path) && (b.size ?? 0) <= MAX_FILE_BYTES)
    .filter((b) => !b.path.endsWith(".json") || b.path.endsWith("package.json"))
    .sort((a, b) => Number(b.path.endsWith("package.json")) - Number(a.path.endsWith("package.json")) || a.path.length - b.path.length)
    .slice(0, MAX_FILES);
  const files: RepoEvidence["files"] = [];
  for (let i = 0; i < picked.length; i += 8)
    await Promise.all(
      picked.slice(i, i + 8).map(async (b) => {
        try { files.push({ path: b.path, content: await getFile(fullName, b.path, token) }); } catch { /* skip unreadable file */ }
      }),
    );
  return { fullName, files, paths };
}

/** Opens a PR on a new branch. Never touches the default branch directly. */
export async function openFixPr(
  token: string,
  fullName: string,
  files: { path: string; content: string }[],
  title: string,
  body: string,
) {
  if (!validRepo(fullName)) throw new Error("Invalid repo name");
  const repo = (await gh(`/repos/${fullName}`, token)) as { default_branch: string };
  const base = repo.default_branch;
  const head = (await gh(`/repos/${fullName}/git/ref/heads/${base}`, token)) as { object: { sha: string } };
  const branch = `compliance/fix-${Date.now()}`;
  await gh(`/repos/${fullName}/git/refs`, token, { method: "POST", body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: head.object.sha }) });
  for (const f of files) {
    const cur = (await gh(`/repos/${fullName}/contents/${f.path}?ref=${branch}`, token)) as { sha: string };
    await gh(`/repos/${fullName}/contents/${f.path}`, token, {
      method: "PUT",
      body: JSON.stringify({ message: `fix: ${title}`, content: Buffer.from(f.content).toString("base64"), sha: cur.sha, branch }),
    });
  }
  const pr = (await gh(`/repos/${fullName}/pulls`, token, { method: "POST", body: JSON.stringify({ title, body, head: branch, base }) })) as { html_url: string };
  return pr.html_url;
}
