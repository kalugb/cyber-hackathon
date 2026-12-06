import { PgBoss } from "pg-boss";

export const SCAN_QUEUE = "scan";
// ghToken is needed to read private repos. It sits in the queue table only until the job is deleted (see sendScan).
export type ScanJob = { scanId: string; url?: string; repo?: string; ghToken?: string };

export async function startBoss(connectionString: string) {
  const boss = new PgBoss(connectionString);
  boss.on("error", (e) => console.error("pg-boss", e));
  await boss.start();
  await boss.createQueue(SCAN_QUEUE);
  return boss;
}

// retryLimit 0: runScan records its own failure, a rerun would duplicate findings.
export const sendScan = (boss: PgBoss, job: ScanJob) => boss.send(SCAN_QUEUE, job, { retryLimit: 0, deleteAfterSeconds: 60, retentionSeconds: 3600 });
