// Run after `docker compose up -d --build`: node smoke.mjs
import net from "node:net";
import { execSync } from "node:child_process";
import assert from "node:assert/strict";
import key from "./ANSWER_KEY.json" with { type: "json" };

const env = await (await fetch("http://localhost:3100/.env")).text();
assert.match(env, /DATABASE_URL=/, "/.env is public");
const order = await (await fetch("http://localhost:3100/api/orders/1")).json();
assert.equal(order.id, 1, "orders API has no auth");
assert.equal((await fetch("http://localhost:3200/.well-known/caas-verify/x")).status, 404, "notyours serves no token");
await new Promise((ok, no) => net.connect(5432, "127.0.0.1").on("connect", ok).on("error", no));

const q = (sql) => execSync(`docker compose exec -T db psql -U shopadmin -d shop -tAc "${sql}"`).toString().trim();
assert.equal(+q("select count(*) from users"), key.seed.users);
assert.equal(+q("select count(*) from customers where ic_number ~ '^[0-9]{6}-00-[0-9]{4}$'"), key.seed.customers);
console.log("demo target OK");
