import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import type { SupabaseClient } from "@supabase/supabase-js";
import { rules } from "./pipeline.js";
import type { ScanJob } from "./queue.js";
import { listRepos, getFile, openFixPr, validRepo } from "./github.js";
import { proposeEdits, editsSchema } from "./llm.js";
import { applyEdits, evidencePath, renderDiff } from "./fixes.js";
import { extractPolicy, isPdf } from "./policies.js";
import { compileRule } from "./compile.js";

type Deps = {
  db: SupabaseClient;
  authenticate: (token: string) => Promise<string | null>;
  enqueue: (job: ScanJob) => Promise<unknown>;
};
type Authed = Request & { userId: string };

const RATE_MS = 10 * 60_000;

export function buildApp({ db, authenticate, enqueue }: Deps) {
  const app = express();
  // FRONTEND_ORIGIN accepts a comma-separated list. Preview deployments get their own *.vercel.app host.
  const allowedOrigins = (process.env.FRONTEND_ORIGIN ?? "http://localhost:3000")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  app.use(
    cors({
      origin: (origin, cb) =>
        cb(null, !origin || allowedOrigins.includes(origin) || /^https:\/\/[\w-]+\.vercel\.app$/.test(origin)),
    }),
  );
  app.use(express.json({ limit: "100kb" }));
  const lastScan = new Map<string, number>(); // shortcut: in-memory, resets on restart; move to DB for multi-instance

  app.get("/api/health", (_req, res) => void res.json({ status: "ok" }));

  app.use("/api", async (req, res, next) => {
    const token = req.headers.authorization?.replace(/^Bearer /, "");
    const userId = token ? await authenticate(token).catch(() => null) : null;
    if (!userId) return void res.status(401).json({ error: "Not signed in" });
    (req as Authed).userId = userId;
    next();
  });

  const ghToken = (req: Request) => req.header("x-github-token") || undefined;
  const wrap = (fn: (req: Authed, res: Response) => Promise<unknown>) => (req: Request, res: Response, next: NextFunction) =>
    fn(req as Authed, res).catch(next);

  app.get("/api/github/repos", wrap(async (req, res) => {
    const t = ghToken(req);
    if (!t) return void res.status(400).json({ error: "GitHub token required" });
    res.json(await listRepos(t));
  }));

  app.post("/api/scans", wrap(async (req, res) => {
    const { url, repo, consent } = req.body ?? {};
    if (consent !== true) return void res.status(400).json({ error: "Consent is required" });
    if (!url && !repo) return void res.status(400).json({ error: "Provide a shop URL or a GitHub repo" });
    let domain: string | null = null;
    if (url) {
      try {
        const u = new URL(url);
        if (!/^https?:$/.test(u.protocol)) throw new Error();
        domain = u.hostname;
      } catch { return void res.status(400).json({ error: "Invalid URL" }); }
    }
    if (repo && !validRepo(repo)) return void res.status(400).json({ error: "Repo must look like owner/name" });
    if (domain && Date.now() - (lastScan.get(domain) ?? 0) < RATE_MS)
      return void res.status(429).json({ error: "This domain was scanned in the last 10 minutes" });
    const { data, error } = await db
      .from("scans")
      .insert({ user_id: req.userId, url: url ?? null, repo: repo ?? null, domain, status: "queued", consent_at: new Date().toISOString() })
      .select("id")
      .single();
    if (error) throw error;
    if (domain) lastScan.set(domain, Date.now());
    try {
      await enqueue({ scanId: data.id, url, repo, ghToken: repo ? ghToken(req) : undefined });
    } catch (e) {
      await db.from("scans").update({ status: "failed", error: "Could not queue the scan" }).eq("id", data.id);
      throw e;
    }
    res.status(202).json({ id: data.id });
  }));

  app.get("/api/scans", wrap(async (req, res) => {
    const { data, error } = await db.from("scans").select("id,url,repo,status,score,created_at").eq("user_id", req.userId).order("created_at", { ascending: false }).limit(50);
    if (error) throw error;
    res.json(data);
  }));

  app.get("/api/scans/:id", wrap(async (req, res) => {
    const { data: scan } = await db.from("scans").select("*").eq("id", req.params.id).eq("user_id", req.userId).maybeSingle();
    if (!scan) return void res.status(404).json({ error: "Not found" });
    const { data: findings } = await db.from("findings").select("*, fixes(id,diff,pr_url)").eq("scan_id", scan.id);
    const meta = new Map<string, { title?: string; ref?: string }>(rules.map((r) => [r.id, r]));
    const { data: mine } = await db.from("policy_rules").select("rule_id,title,source_doc,source_page").eq("user_id", req.userId).in("rule_id", (findings ?? []).map((f) => f.rule_id));
    for (const p of mine ?? []) if (!meta.has(p.rule_id)) meta.set(p.rule_id, { title: p.title, ref: `${p.source_doc}, page ${p.source_page}` });
    res.json({
      scan,
      findings: (findings ?? []).map((f) => ({ ...f, title: meta.get(f.rule_id)?.title, ref: meta.get(f.rule_id)?.ref })),
    });
  }));

  async function ownFinding(req: Authed, id: string) {
    const { data } = await db.from("findings").select("*, scans!inner(user_id, repo)").eq("id", id).eq("scans.user_id", req.userId).maybeSingle();
    return data;
  }

  app.post("/api/findings/:id/fix", wrap(async (req, res) => {
    const f = await ownFinding(req, String(req.params.id));
    const token = ghToken(req);
    if (!f || f.source !== "repo" || f.status !== "fail") return void res.status(404).json({ error: "No fixable finding" });
    const paths = [...new Set((f.evidence as string[]).map(evidencePath).filter((p): p is string => !!p))].slice(0, 3);
    if (!paths.length) return void res.status(422).json({ error: "This finding cannot be fixed automatically. Follow the manual steps." });
    const files = await Promise.all(paths.map(async (path) => ({ path, content: await getFile(f.scans.repo, path, token) })));
    const rule = rules.find((r) => r.id === f.rule_id)!;
    const edits = await proposeEdits(rule, f, files);
    const diff = renderDiff(edits);
    const { data, error } = await db.from("fixes").insert({ finding_id: f.id, edits, diff }).select("id").single();
    if (error) throw error;
    res.json({ id: data.id, diff });
  }));

  app.post("/api/fixes/:id/apply", wrap(async (req, res) => {
    const token = ghToken(req);
    if (!token) return void res.status(400).json({ error: "GitHub token required" });
    const { data: fix } = await db.from("fixes").select("*").eq("id", req.params.id).maybeSingle();
    const f = fix && (await ownFinding(req, fix.finding_id));
    if (!fix || !f) return void res.status(404).json({ error: "Not found" });
    if (fix.pr_url) return void res.json({ pr_url: fix.pr_url });
    const edits = editsSchema.shape.edits.parse(fix.edits);
    const current = new Map<string, string>();
    for (const p of new Set(edits.map((e) => e.path))) current.set(p, await getFile(f.scans.repo, p, token));
    let changed;
    try { changed = applyEdits(current, edits); } catch (e) { return void res.status(409).json({ error: (e as Error).message }); }
    const rule = rules.find((r) => r.id === f.rule_id)!;
    const body = `Automated fix suggested by the Compliance Scanner. Review before merging.\n\n**Issue:** ${rule.title}\n**Why it matters:** ${rule.description}\n**Reference:** ${rule.ref}\n\n\`\`\`diff\n${fix.diff}\n\`\`\``;
    const pr_url = await openFixPr(token, f.scans.repo, changed, `Fix: ${rule.title}`, body);
    await db.from("fixes").update({ pr_url }).eq("id", fix.id);
    res.json({ pr_url });
  }));

  app.get("/api/policies", wrap(async (req, res) => {
    const { data, error } = await db.from("policy_rules").select("*").eq("user_id", req.userId).order("created_at", { ascending: true });
    if (error) throw error;
    res.json(data);
  }));

  app.post("/api/policies", express.raw({ type: "application/pdf", limit: "20mb" }), wrap(async (req, res) => {
    // The extractor is a Python CLI in the repo; it is only available in the Docker/local setup.
    if (process.env.VERCEL) return void res.status(501).json({ error: "PDF policy extraction is not available on this deployment. Run the backend locally or in Docker." });
    const name = String(req.query.name ?? "").trim().slice(0, 100);
    if (!name) return void res.status(400).json({ error: "Give the policy a name" });
    if (!isPdf(req.body)) return void res.status(400).json({ error: "Upload a PDF file" });
    let out;
    try {
      out = await extractPolicy(req.body, name);
    } catch (e) {
      console.error(e);
      return void res.status(502).json({ error: "Could not read the policy. Check that it has selectable text and try again." });
    }
    if (out.accepted.length) {
      const rows = out.accepted.map(({ check, ...r }) => ({ ...r, check_text: check, user_id: req.userId }));
      // Existing rule ids are kept, so re-uploading never undoes an earlier approval.
      const { error } = await db.from("policy_rules").upsert(rows, { onConflict: "user_id,rule_id", ignoreDuplicates: true });
      if (error) throw error;
    }
    res.status(201).json({ added: out.accepted.length, rejected: out.rejected });
  }));

  app.patch("/api/policies/:id", wrap(async (req, res) => {
    const status = req.body?.status;
    if (!["pending", "approved", "rejected"].includes(status)) return void res.status(400).json({ error: "Invalid status" });
    const where = { id: String(req.params.id), user_id: req.userId };
    const { data: row, error: e1 } = await db.from("policy_rules").select("*").eq("id", where.id).eq("user_id", where.user_id).maybeSingle();
    if (e1) throw e1;
    if (!row) return void res.status(404).json({ error: "Not found" });
    let prepared: { compiled: unknown; skip_reason: string | null } = { compiled: null, skip_reason: null };
    if (status === "approved") {
      try {
        prepared = await compileRule(row);
      } catch (e) {
        console.error(e);
        return void res.status(502).json({ error: "Could not prepare this rule's check right now. Try approving again." });
      }
    }
    const { error } = await db.from("policy_rules").update({ status, ...prepared }).eq("id", where.id).eq("user_id", where.user_id);
    if (error) throw error;
    res.json({ id: where.id, status, ...prepared });
  }));

  app.use((err: Error & { ghStatus?: number }, _req: Request, res: Response, _next: NextFunction) => {
    console.error(err);
    if (err.ghStatus === 401 || err.ghStatus === 403) return void res.status(401).json({ error: "GitHub rejected the token. Sign out, then sign in with GitHub again." });
    if (err.ghStatus === 404) return void res.status(404).json({ error: "Repo or file not found, or your GitHub token cannot read it." });
    res.status(500).json({ error: "Something went wrong" });
  });
  return app;
}
