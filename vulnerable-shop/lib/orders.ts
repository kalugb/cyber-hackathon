import { pool } from "./db";

export type OrderDetail = {
  id: number;
  user_id: number | null;
  status: string;
  total_cents: number;
  shipping_address: string;
  notes: string | null;
  created_at: string;
  customer_name: string;
  ic_number: string;
  phone: string;
  items: { product_id: number; name: string; quantity: number; unit_price_cents: number }[];
};

export async function getOrder(id: number): Promise<OrderDetail | null> {
  const { rows } = await pool.query<OrderDetail>(
    `SELECT o.id, o.user_id, o.status, o.total_cents, o.shipping_address, o.notes, o.created_at,
            c.full_name AS customer_name, c.ic_number, c.phone,
            COALESCE(json_agg(json_build_object(
              'product_id', p.id, 'name', p.name,
              'quantity', i.quantity, 'unit_price_cents', i.unit_price_cents
            )) FILTER (WHERE i.id IS NOT NULL), '[]') AS items
       FROM orders o
       JOIN customers c ON c.id = o.customer_id
       LEFT JOIN order_items i ON i.order_id = o.id
       LEFT JOIN products p ON p.id = i.product_id
      WHERE o.id = $1
      GROUP BY o.id, c.id`,
    [id]
  );
  return rows[0] ?? null;
}
