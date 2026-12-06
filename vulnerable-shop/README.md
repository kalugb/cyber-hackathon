# KedaiMaju — deliberately vulnerable demo shop

> **Warning:** this app is insecure on purpose. It is the scan target for the CaaS
> compliance server's live demo. Use fake data only. Run it only on your own machine
> or on the throwaway demo VPS, and tear the VPS down after the demo.

KedaiMaju is a small Malaysian e-commerce shop (Next.js 16 + Postgres 17). It has 17
planted weaknesses. Each one is listed in [`answer-key.json`](answer-key.json), with
its file, its OWASP Top 10:2025 category, the PDPA section it puts at risk, and the
tool expected to find it. That file is the test oracle for the scanner.

## Run it locally

Requirements: Node 22+, and Docker Desktop running.

```powershell
cd vulnerable-shop
npm install
npm run db:up      # Postgres 17 on 0.0.0.0:5432
npm run db:seed    # 40 fake customers, 60 orders
npm run dev        # http://localhost:3000
npm run verify     # confirms every weakness is live
```

**Already running Postgres on 5432?** Publish the demo database on another port and
point the app at it. On the VPS, leave `KEDAI_DB_PORT` unset so 5432 stays exposed.

```powershell
$env:KEDAI_DB_PORT = "5433"
$env:DATABASE_URL = "postgresql://kedai_admin:Kd8xQ2mZp7Lw4vNr9TfY@localhost:5433/kedai"
npm run db:up; npm run db:seed; npm run dev
```

Demo logins:

| Email | Password | Role in the demo |
| --- | --- | --- |
| `demo@example.com` | `demo1234` | The "attacker" who logs in |
| `aisyah@example.com` | `aisyah2024` | The victim; owns order #1 |

To reset the database: `docker compose down -v`, then `npm run db:up` and `npm run db:seed`.

## Deploy to the demo VPS

```bash
git clone <repo> && cd <repo>/vulnerable-shop
docker compose --profile full up -d --build   # shop on :80, Postgres on :5432
DATABASE_URL=postgresql://kedai_admin:Kd8xQ2mZp7Lw4vNr9TfY@localhost:5432/kedai node scripts/seed.mjs
```

For the doc's Vercel setup, deploy this folder as its own Vercel project. Set
`DATABASE_URL` to the VPS's public IP on port 5432.

## Two-minute demo script

1. `GET /.env`: the database password and payment secret are public (VULN-03).
2. Log in as `demo@example.com` and open `/orders/1`. That is Aisyah's order, with her
   IC number and address (VULN-06). `/api/orders/1` returns the same data without
   logging in at all.
3. `/search?q=<img src=x onerror=alert(document.cookie)>`: the search page runs
   injected script and shows the session cookie (VULN-08 + VULN-11).
4. Open DevTools → Network on a fresh visit. Google Analytics and Meta Pixel load
   before the cookie banner is answered (VULN-09).
5. Run CaaS: it finds these, opens a pull request that adds argon2 hashing and the
   ownership check, and the rescan score goes up.

## Planted weaknesses (summary)

| ID | Weakness | Where |
| --- | --- | --- |
| VULN-01 | Postgres open on 0.0.0.0:5432 | `docker-compose.yml` |
| VULN-02 | DB credentials hard-coded | `lib/db.ts` |
| VULN-03 | Public `.env` | `public/env.txt` served at `/.env` |
| VULN-04 | Plain-text passwords | `users.password`, auth routes |
| VULN-05 | Unencrypted IC numbers, phones and addresses | `customers` table |
| VULN-06 | IDOR on orders | `app/api/orders/[id]/route.ts` |
| VULN-07 | Payment secret in the browser bundle | `app/checkout/CheckoutForm.tsx` |
| VULN-08 | Reflected XSS | `app/search/page.tsx` |
| VULN-09 | Trackers before consent | `app/layout.tsx` |
| VULN-10 | lodash 4.17.15 | `package.json` |
| VULN-11 | Unsigned session cookie without flags | `lib/session.ts` |
| VULN-12 | No security headers | `next.config.ts` |
| VULN-13 | Privacy notice English only | `app/privacy/page.tsx` |
| VULN-14 | IC number collected unnecessarily | register and checkout forms |
| VULN-15 | Plain HTTP (VPS only) | `docker-compose.yml` |
| VULN-16 | Container runs as root | `Dockerfile` |
| VULN-17 | Error details leaked | `app/api/orders/route.ts` |

Every weakness is marked in the code with a `VULN-xx` comment. When you add a new
one, add it to `answer-key.json` and to `scripts/verify-weaknesses.mjs`.

## Fake data rules

- IC numbers use the unallocated `00` place-of-birth code (`YYMMDD-00-NNNN`).
- Emails use `example.com`; addresses use "Jalan Contoh" (Example Street).
- Every secret in this folder is fake and unique to this demo. Never reuse one anywhere real.
