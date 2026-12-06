import type { SupabaseClient } from "@supabase/supabase-js";
import { loadRules } from "./rules.js";
import { collectWeb } from "./collectWeb.js";
import { collectRepo } from "./github.js";
import { scanRepoTools } from "./tools.js";
import { evaluate, score, topRisks, type Evidence } from "./engine.js";
import { explain } from "./llm.js";
import { loadUserRules } from "./compile.js";

export const rules = loadRules();
const builtinIds = new Set(rules.map((r) => r.id));

export async function runScan(db: SupabaseClient, scanId: string, input: { url?: string; repo?: string; ghToken?: string }) {
  try {
    await db.from("scans").update({ status: "running" }).eq("id", scanId);
    // The owner's approved policy rules run on this scan too; consent for the scan was recorded when it was created.
    const { data: owner } = await db.from("scans").select("user_id").eq("id", scanId).single();
    const policyRules = owner ? await loadUserRules(db, owner.user_id, builtinIds) : [];
    const urlRules = [...rules, ...policyRules];
    const ev: Evidence = {};
    // Consent was recorded at scan creation, so light probes are allowed.
    // Vercel Functions do not ship git/semgrep/trivy/gitleaks. The URL and GitHub API checks still run there;
    // the repo-tool checks run only on the Docker worker (or locally).
    const toolScan = input.repo && !process.env.VERCEL
      ? scanRepoTools(input.repo, rules, undefined, input.ghToken).catch((e) => {
          console.warn("Repo tool scan skipped:", (e as Error).message);
          return [];
        })
      : Promise.resolve([]);
    const [web, repo, toolFindings] = await Promise.all([
      input.url ? collectWeb(input.url, urlRules, { probe: true }) : undefined,
      input.repo ? collectRepo(input.repo, input.ghToken) : undefined,
      toolScan,
    ]);
    if (web) ev.web = web;
    if (repo) ev.repo = repo;
    const findings = [...evaluate(urlRules, ev), ...toolFindings];
    const rows = findings.map((f) => ({ ...f, scan_id: scanId }));
    const { data: inserted, error } = await db.from("findings").insert(rows).select("id, rule_id");
    if (error) throw error;
    await db.from("scans").update({ score: score(findings), status: "done" }).eq("id", scanId);

    // Explanations are a separate step: the score is already saved if the LLM is down.
    try {
      const items = await explain(topRisks(findings, 10), urlRules);
      await Promise.all(
        items.map((it) => db.from("findings").update({ explanation: it }).eq("id", inserted.find((r) => r.rule_id === it.rule_id)!.id)),
      );
    } catch (e) {
      await db.from("scans").update({ explain_error: String((e as Error).message).slice(0, 300) }).eq("id", scanId);
    }
  } catch (e) {
    await db.from("scans").update({ status: "failed", error: String((e as Error).message).slice(0, 300) }).eq("id", scanId);
  }
}
