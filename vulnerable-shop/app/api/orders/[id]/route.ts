import { getOrder } from "@/lib/orders";

// VULN-06: IDOR / broken object-level authorisation. Any visitor, logged in or
// not, can read any order (with the buyer's IC number, phone and address) by
// changing the number: /api/orders/1, /api/orders/2, ...
// The fix is to load the session user and require order.user_id === user.id.
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^\d+$/.test(id)) {
    return Response.json({ error: "Invalid order id" }, { status: 400 });
  }
  const order = await getOrder(Number(id));
  if (!order) {
    return Response.json({ error: "Order not found" }, { status: 404 });
  }
  return Response.json(order);
}
