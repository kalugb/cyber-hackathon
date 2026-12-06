import { notFound } from "next/navigation";
import Link from "next/link";
import { formatRM } from "@/lib/db";
import { getOrder } from "@/lib/orders";

// VULN-06 (UI side): the order page has the same missing ownership check as
// /api/orders/[id], so /orders/1, /orders/2, ... show other buyers' details.
export default async function OrderPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^\d+$/.test(id)) notFound();
  const order = await getOrder(Number(id));
  if (!order) notFound();

  return (
    <>
      <h1>Order #{order.id}</h1>
      <p>
        Status: <strong>{order.status}</strong> · Placed {new Date(order.created_at).toLocaleDateString("en-MY")}
      </p>
      <table>
        <thead>
          <tr>
            <th>Item</th>
            <th>Qty</th>
            <th>Price</th>
          </tr>
        </thead>
        <tbody>
          {order.items.map((it) => (
            <tr key={it.product_id}>
              <td>{it.name}</td>
              <td>{it.quantity}</td>
              <td>{formatRM(it.unit_price_cents * it.quantity)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p>
        Total: <strong>{formatRM(order.total_cents)}</strong>
      </p>
      <h2>Delivery</h2>
      <p>
        {order.customer_name}
        <br />
        IC: {order.ic_number}
        <br />
        Phone: {order.phone}
        <br />
        {order.shipping_address}
      </p>
      <Link href="/">Continue shopping</Link>
    </>
  );
}
