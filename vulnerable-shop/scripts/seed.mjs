// Seeds the KedaiMaju demo database with FAKE customers, users and orders.
//
// Every value is invented:
//   - IC numbers use the unallocated "00" place-of-birth code (YYMMDD-00-NNNN)
//   - emails use the reserved example.com domain
//   - addresses use "Jalan Contoh" (literally "Example Street")
//
// Deliberately insecure on purpose: passwords and IC numbers go in as plain
// text, which is exactly what the CaaS scanner is meant to find.
//
// Usage: npm run db:seed   (DATABASE_URL overrides the local default)

import pg from "pg";

const DATABASE_URL =
  process.env.DATABASE_URL ??
  "postgresql://kedai_admin:Kd8xQ2mZp7Lw4vNr9TfY@localhost:5432/kedai";

// Deterministic PRNG so every teammate gets the same data (and the answer key
// counts stay stable).
function mulberry32(seed) {
  return () => {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(20261206);
const pick = (arr) => arr[Math.floor(rand() * arr.length)];
const int = (min, max) => min + Math.floor(rand() * (max - min + 1));
const pad = (n, w) => String(n).padStart(w, "0");

const FIRST = [
  "Aisyah", "Ahmad", "Siti", "Muhammad", "Nurul", "Hafiz", "Mei Ling", "Wei Jie",
  "Kavitha", "Arjun", "Farah", "Daniel", "Priya", "Jun Hao", "Amirah", "Ravi",
  "Hui Min", "Zulkifli", "Deepa", "Irfan",
];
const LAST = [
  "binti Ismail", "bin Rahman", "Tan", "Lim", "a/p Subramaniam", "bin Yusof",
  "Wong", "a/l Krishnan", "binti Hassan", "Chong", "Lee", "binti Osman",
];
const TOWNS = [
  ["43000", "Kajang", "Selangor"],
  ["47301", "Petaling Jaya", "Selangor"],
  ["50450", "Kuala Lumpur", "W.P. Kuala Lumpur"],
  ["10200", "George Town", "Pulau Pinang"],
  ["80100", "Johor Bahru", "Johor"],
  ["20000", "Kuala Terengganu", "Terengganu"],
  ["93000", "Kuching", "Sarawak"],
  ["30000", "Ipoh", "Perak"],
];
const WEAK_PASSWORDS = [
  "password123", "12345678", "iloveyou", "qwerty123", "abc12345", "sayang123",
  "malaysia1", "welcome1", "letmein", "000000", "admin123", "kucingcomel",
];

function fakeIc() {
  const year = rand() < 0.8 ? int(60, 99) : int(0, 4);
  const month = int(1, 12);
  const day = int(1, 28);
  // "00" is not an allocated place-of-birth code, so these can never be real ICs.
  return `${pad(year, 2)}${pad(month, 2)}${pad(day, 2)}-00-${pad(int(0, 9999), 4)}`;
}

function fakeAddress() {
  const [postcode, town, state] = pick(TOWNS);
  return `No. ${int(1, 199)}, Jalan Contoh ${int(1, 30)}, Taman Demo, ${postcode} ${town}, ${state}`;
}

function fakePhone() {
  return `+60 1${int(0, 9)}-000 ${pad(int(0, 9999), 4)}`;
}

function slug(name) {
  return name.toLowerCase().replace(/[^a-z]+/g, ".").replace(/^\.|\.$/g, "");
}

const client = new pg.Client({ connectionString: DATABASE_URL });
await client.connect();

try {
  await client.query("BEGIN");
  await client.query(
    "TRUNCATE order_items, orders, customers, users RESTART IDENTITY CASCADE"
  );

  const { rows: products } = await client.query(
    "SELECT id, price_cents FROM products ORDER BY id"
  );
  if (products.length === 0) {
    throw new Error("No products found. Did db/init.sql run? Try: docker compose down -v && docker compose up -d db");
  }

  // Two fixed accounts for the live demo: log in as demo, then read Aisyah's
  // order through the IDOR.
  const fixed = [
    { email: "demo@example.com", password: "demo1234", name: "Demo Pembeli" },
    { email: "aisyah@example.com", password: "aisyah2024", name: "Aisyah binti Ismail" },
  ];

  const people = [...fixed];
  const usedEmails = new Set(fixed.map((p) => p.email));
  while (people.length < 40) {
    const name = `${pick(FIRST)} ${pick(LAST)}`;
    let email = `${slug(name)}@example.com`;
    if (usedEmails.has(email)) email = `${slug(name)}${int(1, 99)}@example.com`;
    if (usedEmails.has(email)) continue;
    usedEmails.add(email);
    people.push({ email, password: pick(WEAK_PASSWORDS), name });
  }

  const customerIds = [];
  for (const p of people) {
    const {
      rows: [user],
    } = await client.query(
      "INSERT INTO users (email, password, full_name) VALUES ($1, $2, $3) RETURNING id",
      [p.email, p.password, p.name]
    );
    const address = fakeAddress();
    const {
      rows: [customer],
    } = await client.query(
      "INSERT INTO customers (user_id, full_name, ic_number, phone, address) VALUES ($1, $2, $3, $4, $5) RETURNING id",
      [user.id, p.name, fakeIc(), fakePhone(), address]
    );
    customerIds.push({ userId: user.id, customerId: customer.id, address });
  }

  // Order #1 always belongs to Aisyah, so "/api/orders/1" is a reliable demo URL.
  const orderOwners = [customerIds[1]];
  while (orderOwners.length < 60) orderOwners.push(pick(customerIds));

  for (const owner of orderOwners) {
    const items = [];
    const count = int(1, 3);
    for (let i = 0; i < count; i++) {
      const product = pick(products);
      items.push({ product, quantity: int(1, 4) });
    }
    const total = items.reduce((s, it) => s + it.product.price_cents * it.quantity, 0);
    const {
      rows: [order],
    } = await client.query(
      "INSERT INTO orders (user_id, customer_id, status, total_cents, shipping_address, created_at) VALUES ($1, $2, $3, $4, $5, now() - ($6 || ' days')::interval) RETURNING id",
      [owner.userId, owner.customerId, pick(["paid", "paid", "shipped", "delivered"]), total, owner.address, String(int(0, 90))]
    );
    for (const it of items) {
      await client.query(
        "INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES ($1, $2, $3, $4)",
        [order.id, it.product.id, it.quantity, it.product.price_cents]
      );
    }
  }

  await client.query("COMMIT");
  console.log(`Seeded ${people.length} users/customers and ${orderOwners.length} orders (all fake).`);
  console.log("Demo logins: demo@example.com / demo1234, aisyah@example.com / aisyah2024");
} catch (err) {
  await client.query("ROLLBACK");
  console.error(err);
  process.exitCode = 1;
} finally {
  await client.end();
}
