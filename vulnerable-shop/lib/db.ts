import { Pool } from "pg";

// VULN-02: database credentials hard-coded in the repo. Anyone who can read
// the code (or its git history) can log straight into the database, which is
// also published on 0.0.0.0:5432 (VULN-01).
const DB_PASSWORD = "Kd8xQ2mZp7Lw4vNr9TfY";
const DATABASE_URL =
  process.env.DATABASE_URL ??
  "postgresql://kedai_admin:Kd8xQ2mZp7Lw4vNr9TfY@localhost:5432/kedai";

const globalForDb = globalThis as unknown as { kedaiPool?: Pool };

export const pool =
  globalForDb.kedaiPool ??
  new Pool({ connectionString: DATABASE_URL, password: DB_PASSWORD, max: 5 });

if (process.env.NODE_ENV !== "production") globalForDb.kedaiPool = pool;

export function formatRM(cents: number): string {
  return `RM ${(cents / 100).toFixed(2)}`;
}
