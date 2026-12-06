# WooCommerce pilot store

A private WordPress + WooCommerce test store, plus the CaaS pilot that checks three safeguards on it, one control each:

| Control | What the pilot checks |
|---|---|
| `PDPA-S9-ACCESS-001` | Only order staff can see and manage customer orders |
| `PDPA-S9-EXPORT-001` | Order exports and backups are limited to authorised staff and not publicly reachable |
| `PDPA-S9-CRYPTO-001` | The database and backups are encrypted at rest |

The results are evidence for selected safeguards relevant to section 9 of Malaysia's PDPA 2010 (the Security Principle). They are not a legal finding. The latest results are in [PILOT-RESULTS.md](PILOT-RESULTS.md).

This store is separate from the Next.js demo in [`../vulnerable-shop`](../vulnerable-shop). The demo is unchanged and still runs on its own.

## What's in the store

- **WordPress 7.1 + WooCommerce 11.3**, with HPOS order storage.
- **Advanced Order Export for WooCommerce** (free) is the export tool.
- **UpdraftPlus** (free) is the backup tool.
- **MariaDB 11.4** runs only on an internal Docker network. It publishes no port and has no route to the host or the internet.
- **The storefront** is published on `127.0.0.1` only, so other machines on your network can't reach it.
- **Fictional data only:**
  - 8 products.
  - 13 customers, with `example.com` emails, "Jalan Contoh" addresses and `+60 10-000` phone numbers.
  - 30 orders, each tagged `_caas_synthetic=1` with the note "SYNTHETIC TEST ORDER".
- **One test account per role:**

  | Login | Role | Should see staff orders |
  |---|---|---|
  | `pilot_admin` | Administrator | yes |
  | `pilot_manager` | Shop Manager | yes |
  | `pilot_editor` | Editor | no |
  | `pilot_customer` | Customer | no |

## Credentials

`npm run init` writes `woo-store/.env` with a random password for the database and for each account. `.env` is git-ignored; only [`.env.example`](.env.example), which holds placeholders, is committed. To log in by hand, read the password from `.env`. To rotate every password, run `npm run init -- --force` and then `npm run store:setup`.

## Start and stop

You need Docker Desktop (running) and Node 20 or later.

```powershell
cd woo-store
npm install
npm run init          # first time only: creates .env
npm run store:up      # starts MariaDB and WordPress
npm run store:setup   # first time (safe to rerun): installs plugins, accounts, fictional data
```

The store is then at http://localhost:8080, with the admin at http://localhost:8080/wp-admin.

| Command | What it does |
|---|---|
| `npm run store:down` | Stops the store and keeps its data |
| `npm run store:up` | Starts it again |
| `npm run store:reset` | Stops it and **deletes** the database, files and backups. Run `store:up` and `store:setup` to rebuild. |
| `npm run store:logs` | Follows the web server log |

## Run the checks

With the store running:

```powershell
npm run pilot
```

Each run:

1. Creates a fresh UpdraftPlus test backup (database only).
2. Collects the role capabilities, plugin settings and storage metadata through wp-cli (`scripts/pilot-facts.php`).
3. Logs in as each test account, and also tries without logging in. For each it:
   - opens the staff order list
   - calls the orders API
   - adds a note to a synthetic order, then deletes it
   - downloads a synthetic order export
   - opens the backup tool
   - downloads the test backup with a valid nonce for its own session
   - fetches the stored backups directly by URL
4. Compares each result with what the agent predicted from the permission settings.
5. Collects the encryption evidence: MariaDB variables, the backup file format, the Docker volumes and the host's BitLocker status.
6. Runs the labelled encryption fixtures.
7. Writes `pilot/out/report.md` and `pilot/out/report.json`. The `pilot/out/` folder is git-ignored and all evidence in it is redacted.

| Command | What it does |
|---|---|
| `npm run pilot -- --no-backup` | Reuses the latest backup instead of making a new one |
| `npm run pilot -- --fixture missing-host-evidence` | Runs control 3 from a **SIMULATED** fixture instead of live evidence. The fixtures are in `pilot/fixtures/encryption/`. |
| `npm run pilot:negative` | Also proves control 2 can fail. It grants the editor role `view_woocommerce_reports`, reruns control 2 (which should report Risk found), then reverts the change. |
| `npm test` | Runs the unit tests: rules, fixtures, status logic, redaction and export metadata |

The exit code is non-zero if a fixture or the negative control gives an unexpected result.

### Status meanings

| Status | Meaning |
|---|---|
| **Verified** | Every live probe matched both the agent's prediction and the control's policy |
| **Risk found** | An account outside the policy roles really could do it, or a stored copy was reachable |
| **Needs evidence** | The evidence is missing, a probe failed, or the prediction and reality disagreed |

These map onto the engine on the `daniel` branch: Verified becomes `pass`, Risk found becomes `fail`, and Needs evidence becomes `null` (not evaluable). The mapping is in `toEngineFinding` in `pilot/src/types.ts`.

## Layout

```
docker-compose.yml        private store (internal DB network, 127.0.0.1 storefront)
scripts/setup.sh          install and configure (run by store:setup)
scripts/seed.php          fictional products, customers, orders
scripts/pilot-facts.php   read-only evidence collector (no customer data)
scripts/make-backup.php   test backup through UpdraftPlus
scripts/mint-nonce.php    test helper: nonce for a given session
pilot/rules/pilot.yaml    the three controls (same shape as the daniel-branch rules)
pilot/src/checks/         one module per control
pilot/fixtures/encryption labelled SIMULATED evidence for control 3
```

## Safety rails

- **Local store only.** The pilot refuses to run if `WOO_URL` is not `localhost`, `127.0.0.1` or `[::1]`.
- **No customer data in the evidence.**
  - Exports are recorded as metadata only: file name, size, row and column counts, and a sha256 prefix.
  - Every evidence string goes through `pilot/src/mask.ts`, which redacts emails, phone numbers, IC numbers, backup nonces, cookies and tokens.
- **Changes on the store are reverted.**
  - The test order note is deleted straight after it is added.
  - The negative control removes the capability it adds, then checks that it is gone.
- **Session cookies stay off the command line.** The cookie used to mint a test nonce reaches the wpcli container as an environment variable passed by name.
