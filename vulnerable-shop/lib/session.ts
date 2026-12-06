import { cookies } from "next/headers";
import { pool } from "./db";

export type SessionUser = { id: number; email: string; full_name: string };

// VULN-11: the "session" is the raw user id in an unsigned cookie
// (kedai_uid=1). It is set without HttpOnly, Secure or SameSite, so it can be
// read by JavaScript (see the XSS in /search) or simply edited to another id.
export const SESSION_COOKIE = "kedai_uid";

export async function currentUser(): Promise<SessionUser | null> {
  const store = await cookies();
  const uid = store.get(SESSION_COOKIE)?.value;
  if (!uid || !/^\d+$/.test(uid)) return null;
  try {
    const { rows } = await pool.query<SessionUser>(
      "SELECT id, email, full_name FROM users WHERE id = $1",
      [Number(uid)]
    );
    return rows[0] ?? null;
  } catch {
    return null;
  }
}
