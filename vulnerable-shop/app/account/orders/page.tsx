import Link from "next/link";
import { redirect } from "next/navigation";
import { pool, formatRM } from "@/lib/db";
import { currentUser } from "@/lib/session";

type Row = { id: number; status: string; total_cents: number; created_at: string };

export default async function MyOrdersPage() {
  const user = await currentUser();
  if (!user) redirect("/login");

  const { rows } = await pool.query<Row>(
    "SELECT id, status, total_cents, created_at FROM orders WHERE user_id = $1 ORDER BY created_at DESC",
    [user.id]
  );

  return (
    <>
      <h1>My orders</h1>
      {rows.length === 0 ? (
        <p className="muted">
          No orders yet. <Link href="/">Start shopping</Link>
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Order</th>
              <th>Date</th>
              <th>Status</th>
              <th>Total</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((o) => (
              <tr key={o.id}>
                <td>
                  <Link href={`/orders/${o.id}`}>#{o.id}</Link>
                </td>
                <td>{new Date(o.created_at).toLocaleDateString("en-MY")}</td>
                <td>{o.status}</td>
                <td>{formatRM(o.total_cents)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
