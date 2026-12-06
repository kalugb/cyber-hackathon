import _ from "lodash";
import { pool } from "@/lib/db";
import { currentUser } from "@/lib/session";

type OrderInput = {
  productId: number;
  quantity: number;
  fullName: string;
  icNumber: string;
  phone: string;
  address: string;
  notes: string;
  paymentSignature: string;
};

const DEFAULT_ORDER: OrderInput = {
  productId: 0,
  quantity: 1,
  fullName: "",
  icNumber: "",
  phone: "",
  address: "",
  notes: "",
  paymentSignature: "",
};

export async function POST(req: Request) {
  const body = await req.json();
  // VULN-10: deep-merging untrusted JSON with an outdated lodash (4.17.15,
  // known prototype-pollution and command-injection CVEs).
  const input: OrderInput = _.merge({}, DEFAULT_ORDER, body);

  const quantity = Math.max(1, Math.min(20, Number(input.quantity) || 1));
  const user = await currentUser();

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const {
      rows: [product],
    } = await client.query<{ id: number; price_cents: number }>(
      "SELECT id, price_cents FROM products WHERE id = $1",
      [Number(input.productId)]
    );
    if (!product) {
      await client.query("ROLLBACK");
      return Response.json({ error: "Unknown product" }, { status: 400 });
    }

    // VULN-05: IC number, phone and address saved unencrypted, again.
    const {
      rows: [customer],
    } = await client.query<{ id: number }>(
      "INSERT INTO customers (user_id, full_name, ic_number, phone, address) VALUES ($1, $2, $3, $4, $5) RETURNING id",
      [user?.id ?? null, input.fullName, input.icNumber, input.phone, input.address]
    );

    // The payment signature computed in the browser is accepted without any
    // server-side check (the secret it uses is public anyway, see VULN-07).
    const {
      rows: [order],
    } = await client.query<{ id: number }>(
      "INSERT INTO orders (user_id, customer_id, total_cents, shipping_address, notes) VALUES ($1, $2, $3, $4, $5) RETURNING id",
      [user?.id ?? null, customer.id, product.price_cents * quantity, input.address, input.notes]
    );
    await client.query(
      "INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES ($1, $2, $3, $4)",
      [order.id, product.id, quantity, product.price_cents]
    );
    await client.query("COMMIT");
    return Response.json({ orderId: order.id }, { status: 201 });
  } catch (err) {
    await client.query("ROLLBACK");
    // VULN-17: internal error details returned to the client.
    return Response.json({ error: String(err) }, { status: 500 });
  } finally {
    client.release();
  }
}
