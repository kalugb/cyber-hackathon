import { NextResponse } from "next/server";
import { pool } from "@/lib/db";
import { SESSION_COOKIE } from "@/lib/session";

export async function POST(req: Request) {
  const form = await req.formData();
  const field = (name: string) => String(form.get(name) ?? "").trim();

  const email = field("email").toLowerCase();
  const password = field("password");
  const fullName = field("full_name");

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    // VULN-04: the password is saved exactly as typed. No bcrypt, no argon2.
    const {
      rows: [user],
    } = await client.query<{ id: number }>(
      "INSERT INTO users (email, password, full_name) VALUES ($1, $2, $3) RETURNING id",
      [email, password, fullName]
    );
    // VULN-05: IC number, phone and address saved unencrypted.
    await client.query(
      "INSERT INTO customers (user_id, full_name, ic_number, phone, address) VALUES ($1, $2, $3, $4, $5)",
      [user.id, fullName, field("ic_number"), field("phone"), field("address")]
    );
    await client.query("COMMIT");

    const res = NextResponse.redirect(new URL("/", req.url), 303);
    // VULN-11: unsigned user id, no HttpOnly / Secure / SameSite.
    res.cookies.set(SESSION_COOKIE, String(user.id), { path: "/" });
    return res;
  } catch {
    await client.query("ROLLBACK");
    return NextResponse.redirect(new URL("/register?error=1", req.url), 303);
  } finally {
    client.release();
  }
}
