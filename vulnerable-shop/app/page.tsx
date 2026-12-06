import Link from "next/link";
import { pool, formatRM } from "@/lib/db";

type Product = { id: number; name: string; description: string; price_cents: number; emoji: string };

export default async function Home() {
  let products: Product[] = [];
  let dbError = false;
  try {
    ({ rows: products } = await pool.query<Product>(
      "SELECT id, name, description, price_cents, emoji FROM products ORDER BY id"
    ));
  } catch {
    dbError = true;
  }

  return (
    <>
      <h1>Barangan tempatan, terus ke pintu anda</h1>
      {dbError ? (
        <p className="error">
          Database not reachable. Run <code>npm run db:up</code> then <code>npm run db:seed</code>.
        </p>
      ) : (
        <div className="grid">
          {products.map((p) => (
            <div key={p.id} className="card">
              <div className="emoji">{p.emoji}</div>
              <h3>{p.name}</h3>
              <p>{p.description}</p>
              <span className="price">{formatRM(p.price_cents)}</span>
              <Link className="button" href={`/checkout?product=${p.id}`}>
                Buy now
              </Link>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
