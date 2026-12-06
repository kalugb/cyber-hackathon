import { NextResponse } from "next/server";
import { pool } from "@/lib/db";
import { SESSION_COOKIE } from "@/lib/session";

export async function POST(req: Request) {
  const form = await req.formData();
  const email = String(form.get("email") ?? "").trim().toLowerCase();
  const password = String(form.get("password") ?? "");

  // VULN-04: plain-text password comparison, which only works because
  // passwords are stored in plain text. No rate limit or lockout either.
  const { rows } = await pool.query<{ id: number }>(
    "SELECT id FROM users WHERE email = $1 AND password = $2",
    [email, password]
  );

  if (rows.length === 0) {
    return NextResponse.redirect(new URL("/login?error=1", req.url), 303);
  }

  const res = NextResponse.redirect(new URL("/", req.url), 303);
  // VULN-11: unsigned user id, no HttpOnly / Secure / SameSite.
  res.cookies.set(SESSION_COOKIE, String(rows[0].id), { path: "/" });
  return res;
}
