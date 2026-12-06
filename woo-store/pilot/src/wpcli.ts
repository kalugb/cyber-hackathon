import { execFileSync } from "node:child_process";
import { STORE_ROOT } from "./config.js";

/** Runs a command in the one-off wpcli container (compose profile "tools"). */
export function compose(args: string[], timeoutMs = 180_000, env?: Record<string, string>): string {
  return execFileSync("docker", ["compose", "--profile", "tools", ...args], {
    cwd: STORE_ROOT,
    env: env ? { ...process.env, ...env } : process.env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: timeoutMs,
  });
}

/** Extra env vars are passed by name only (-e NAME), so their values never appear on a command line. */
export function wp(args: string[], timeoutMs?: number, env?: Record<string, string>): string {
  const pass = Object.keys(env ?? {}).flatMap((k) => ["-e", k]);
  return compose(["run", "--rm", "-T", ...pass, "wpcli", "wp", ...args], timeoutMs, env);
}

/** Runs a shell command inside the running web server container (e.g. to list its /tmp). */
export function inWordpress(cmd: string): string {
  return compose(["exec", "-T", "wordpress", "sh", "-c", cmd]);
}

/**
 * Runs a PHP script from woo-store/scripts in WordPress and returns the JSON
 * it prints between CAAS-JSON markers (so PHP notices cannot corrupt it).
 */
export function wpJson<T>(script: string, args: string[] = [], timeoutMs?: number, env?: Record<string, string>): T {
  const out = wp(["eval-file", `/scripts/${script}`, ...args], timeoutMs, env);
  const m = out.match(/CAAS-JSON-BEGIN\n([\s\S]*?)\nCAAS-JSON-END/);
  if (!m) throw new Error(`${script} printed no JSON. Output:\n${out.slice(0, 800)}`);
  return JSON.parse(m[1]) as T;
}

export function dockerAvailable(): boolean {
  try {
    execFileSync("docker", ["info", "--format", "{{.ServerVersion}}"], { stdio: "ignore", timeout: 15_000 });
    return true;
  } catch {
    return false;
  }
}
