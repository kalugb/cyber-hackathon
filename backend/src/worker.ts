import { createClient } from "@supabase/supabase-js";
import { runScan } from "./pipeline.js";
import { SCAN_QUEUE, startBoss, type ScanJob } from "./queue.js";

const { SUPABASE_URL, SUPABASE_SECRET_KEY, QUEUE_DATABASE_URL } = process.env;
if (!SUPABASE_URL || !SUPABASE_SECRET_KEY || !QUEUE_DATABASE_URL) throw new Error("SUPABASE_URL, SUPABASE_SECRET_KEY and QUEUE_DATABASE_URL must be set");

const db = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, { auth: { persistSession: false } });
const boss = await startBoss(QUEUE_DATABASE_URL);
await boss.work<ScanJob>(SCAN_QUEUE, async ([job]) => {
  if (job) await runScan(db, job.data.scanId, job.data);
});
console.log("Worker waiting for scans");
process.on("SIGTERM", () => void boss.stop().then(() => process.exit(0)));
