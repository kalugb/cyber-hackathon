import Link from "next/link";
import { pool, formatRM } from "@/lib/db";
import CheckoutForm from "./CheckoutForm";

type Product = { id: number; name: string; price_cents: number; emoji: string };

export default async function CheckoutPage({
  searchParams,
}: {
  searchParams: Promise<{ product?: string }>;
}) {
  const { product: productId } = await searchParams;
  let product: Product | undefined;
  if (productId && /^\d+$/.test(productId)) {
    try {
      ({
        rows: [product],
      } = await pool.query<Product>("SELECT id, name, price_cents, emoji FROM products WHERE id = $1", [
        Number(productId),
      ]));
    } catch {
      product = undefined;
    }
  }

  if (!product) {
    return (
      <>
        <h1>Checkout</h1>
        <p>
          Pick a product first. <Link href="/">Back to the shop</Link>
        </p>
      </>
    );
  }

  return (
    <>
      <h1>Checkout</h1>
      <p>
        {product.emoji} <strong>{product.name}</strong> - {formatRM(product.price_cents)} each
      </p>
      <CheckoutForm productId={product.id} unitPriceCents={product.price_cents} />
    </>
  );
}
