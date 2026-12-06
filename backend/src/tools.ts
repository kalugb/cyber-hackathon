import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { Rule, Tool } from "./rules.js";
import type { Finding } from "./engine.js";
import { toFindings, type ToolHit } from "./adapters/index.js";
import { parseGitleaks } from "./adapters/gitleaks.js";
import { parseSemgrep } from "./adapters/semgrep.js";
import { parseTrivy } from "./adapters/trivy.js";
import { validRepo } from "./github.js";

export type Run = (cmd: string, args: string[]) => Promise<string>;

const exec = promisify(execFile);
// No shell, a minute-scale timeout and no inherited secrets: tools read code that belongs to someone else.
export const run: Run = async (cmd, args) =>
  (await exec(cmd, args, { timeout: 300_000, maxBuffer: 20_000_000, env: { PATH: process.env.PATH, HOME: process.env.HOME, GIT_TERMINAL_PROMPT: "0" } })).stdout;

const worker = (p: string) => fileURLToPath(new URL(`../worker/${p}`, import.meta.url));
const version = (out: string) => out.match(/\d+\.\d+\.\d+/)?.[0] ?? "unknown";

type Spec = { tool: Tool; cmd: string; version: string[]; args: (dir: string, out: string, mode: "git" | "dir") => string[]; parse: (json: unknown) => ToolHit[] };
const SPECS: Spec[] = [
  {
    tool: "gitleaks", cmd: "gitleaks", version: ["version"], parse: parseGitleaks,
    args: (dir, out, mode) => [mode, dir, "--config", worker("gitleaks.toml"), "--report-format", "json", "--report-path", out, "--exit-code", "0", "--redact", "--no-banner"],
  },
  {
    tool: "semgrep", cmd: "semgrep", version: ["--version"], parse: parseSemgrep,
    args: (dir, out) => ["--config", worker("semgrep"), "--json", "--output", out, "--metrics=off", "--disable-version-check", "--quiet", "--no-git-ignore", dir],
  },
  {
    tool: "trivy", cmd: "trivy", version: ["--version"], parse: parseTrivy,
    args: (dir, out) => ["config", "--format", "json", "--output", out, "--quiet", dir],
  },
];

/** Runs the repo-side tools on a checked-out directory. `git` mode also scans history, `dir` scans files only. */
export async function scanDir(dir: string, rules: Rule[], mode: "git" | "dir", sh: Run = run): Promise<Finding[]> {
  const tmp = await mkdtemp(join(tmpdir(), "caas-"));
  try {
    const perTool = await Promise.all(
      SPECS.map(async (s) => {
        const out = join(tmp, `${s.tool}.json`);
        const ver = version(await sh(s.cmd, s.version));
        await sh(s.cmd, s.args(dir, out, mode));
        // Tools print absolute paths; findings and fixes use repo-relative ones.
        const hits = s.parse(JSON.parse(await readFile(out, "utf8"))).map((h) => ({ ...h, evidence: h.evidence.replace(`${dir}/`, "") }));
        const { findings, dropped } = toFindings(rules, s.tool, ver, hits);
        if (dropped.length) console.warn(`${s.tool}: ${dropped.length} hit(s) not mapped to a control`, [...new Set(dropped.map((d) => d.id))]);
        return findings;
      }),
    );
    return perTool.flat();
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}

/** Shallow-clones a public GitHub repo, scans it, and always deletes the clone. */
export async function scanRepoTools(repo: string, rules: Rule[], sh: Run = run, token?: string): Promise<Finding[]> {
  if (!validRepo(repo)) throw new Error("Invalid repo name, expected owner/name");
  const tmp = await mkdtemp(join(tmpdir(), "caas-clone-"));
  try {
    // Header instead of a token in the URL, so it is not written to .git/config of the clone.
    const auth = token ? ["-c", `http.extraheader=Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`] : [];
    // execFile errors echo the command line, which would leak the token into scans.error.
    await sh("git", [...auth, "clone", "--depth", "50", "--quiet", `https://github.com/${repo}.git`, tmp]).catch(() => {
      throw new Error("Could not clone the repo. Check the name and that your GitHub token can read it.");
    });
    return await scanDir(tmp, rules, "git", sh);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}
