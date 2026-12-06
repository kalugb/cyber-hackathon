import Link from "next/link";
import { pool, formatRM } from "@/lib/db";

type Product = { id: number; name: string; price_cents: number; emoji: string };

export default async function SearchPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string | string[] }>;
}) {
  const raw = (await searchParams).q;
  const q = Array.isArray(raw) ? raw[0] : (raw ?? "");

  let results: Product[] = [];
  try {
    ({ rows: results } = await pool.query<Product>(
      "SELECT id, name, price_cents, emoji FROM products WHERE name ILIKE $1 ORDER BY id",
      [`%${q}%`]
    ));
  } catch {
    results = [];
  }

  return (
    <>
      {/* VULN-08: reflected XSS. The search term is written into the page as
          raw HTML, e.g. /search?q=<img src=x onerror=alert(document.cookie)> */}
      <h1 dangerouslySetInnerHTML={{ __html: `Results for "${q}"` }} />
      {results.length === 0 ? (
        <p className="muted">No products found.</p>
      ) : (
        <ul>
          {results.map((p) => (
            <li key={p.id}>
              {p.emoji} <Link href={`/checkout?product=${p.id}`}>{p.name}</Link> - {formatRM(p.price_cents)}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
