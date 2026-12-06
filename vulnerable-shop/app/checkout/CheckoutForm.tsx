"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

// VULN-07: the payment gateway's merchant secret lives in a client component,
// so it is shipped to every visitor inside the JavaScript bundle. It belongs on
// the server only. (Fake value.)
const PAYMENT_GATEWAY_SECRET = "kmpay_secret_9f3Kx72LqPzW0vTn5RbY8cHdQ1";

async function signPayment(payload: string): Promise<string> {
  // crypto.subtle only exists on HTTPS or localhost; the demo VPS is plain HTTP.
  if (!globalThis.crypto?.subtle) return btoa(`${PAYMENT_GATEWAY_SECRET}:${payload}`);
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(PAYMENT_GATEWAY_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export default function CheckoutForm({
  productId,
  unitPriceCents,
}: {
  productId: number;
  unitPriceCents: number;
}) {
  const router = useRouter();
  const [quantity, setQuantity] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    const form = new FormData(e.currentTarget);
    const total = unitPriceCents * quantity;
    const body = {
      productId,
      quantity,
      fullName: form.get("fullName"),
      icNumber: form.get("icNumber"),
      phone: form.get("phone"),
      address: form.get("address"),
      notes: form.get("notes"),
      paymentSignature: await signPayment(`${productId}:${quantity}:${total}`),
    };
    const res = await fetch("/api/orders", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? "Order failed");
      setSubmitting(false);
      return;
    }
    router.push(`/orders/${data.orderId}`);
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <label>
        Quantity
        <input
          type="number"
          min={1}
          max={20}
          value={quantity}
          onChange={(e) => setQuantity(Number(e.target.value) || 1)}
        />
      </label>
      <label>
        Full name
        <input name="fullName" required />
      </label>
      {/* VULN-14: IC number demanded at checkout, which is excessive. */}
      <label>
        IC number (MyKad)
        <input name="icNumber" placeholder="900101-00-1234" required />
      </label>
      <label>
        Phone
        <input name="phone" required />
      </label>
      <label>
        Delivery address
        <textarea name="address" rows={3} required />
      </label>
      <label>
        Notes for seller
        <input name="notes" />
      </label>
      <p>
        Total: <strong>RM {((unitPriceCents * quantity) / 100).toFixed(2)}</strong>
      </p>
      {error && <p className="error">{error}</p>}
      <button type="submit" disabled={submitting}>
        {submitting ? "Placing order..." : "Pay now"}
      </button>
    </form>
  );
}
