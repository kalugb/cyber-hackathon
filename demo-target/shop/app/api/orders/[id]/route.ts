import { pool } from "../../../../lib/db";

// planted: IDOR, any caller can read any order
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { rows } = await pool.query("SELECT * FROM orders WHERE id = $1", [id]);
  return Response.json(rows[0] ?? null);
}
