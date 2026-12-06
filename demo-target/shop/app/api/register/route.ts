import { pool } from "../../../lib/db";

export async function POST(req: Request) {
  const f = await req.formData();
  const { rows } = await pool.query("INSERT INTO users (email, password) VALUES ($1, $2) RETURNING id", [f.get("email"), f.get("password")]); // planted: plaintext password
  await pool.query("INSERT INTO customers (user_id, name, ic_number, address) VALUES ($1, $2, $3, $4)", [rows[0].id, f.get("email"), f.get("ic_number"), f.get("address")]); // planted: plaintext IC
  return Response.json({ ok: true });
}
