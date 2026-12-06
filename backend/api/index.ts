import { createClient } from "@supabase/supabase-js";
import { waitUntil } from "@vercel/functions";
import { buildApp } from "../src/app.js";
import { runScan } from "../src/pipeline.js";
import type { ScanJob } from "../src/queue.js";

// Vercel entry point. The Docker worker (pg-boss + scanner binaries) is not used here:
// the scan runs inside this function and `waitUntil` keeps it alive after the 202 response.
const { SUPABASE_URL, SUPABASE_SECRET_KEY } = process.env;
if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) {
  console.error("SUPABASE_URL and SUPABASE_SECRET_KEY must be set in the Vercel project");
}

const db = createClient(SUPABASE_URL ?? "https://placeholder.supabase.co", SUPABASE_SECRET_KEY ?? "placeholder", {
  auth: { persistSession: false },
});

const app = buildApp({
  db,
  authenticate: async (token) => (await db.auth.getUser(token)).data.user?.id ?? null,
  enqueue: async (job: ScanJob) => {
    waitUntil(runScan(db, job.scanId, job));
  },
});

export default app;
