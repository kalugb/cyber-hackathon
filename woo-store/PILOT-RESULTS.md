# CaaS WooCommerce pilot: results

**Run:** 6 December 2026, `npm run pilot:negative` against the private test store at `http://localhost:8080`.
**Stack:**
- WordPress 7.1.5
- WooCommerce 11.3.1 (HPOS)
- Advanced Order Export for WooCommerce 4.1.4 (free)
- UpdraftPlus 1.26.16 (free)
- MariaDB 11.4.14

**Data:** fictional only: 30 synthetic orders across 13 fictional customers.

> **Scope.** This is evidence for selected safeguards relevant to the Security Principle in section 9 of Malaysia's Personal Data Protection Act 2010. Section 9 requires a data user to take practical steps to protect personal data from loss, misuse, modification, unauthorised or accidental access or disclosure, alteration or destruction.
>
> These three checks cover part of that: access control, protection of bulk copies, and encryption at rest. They are not a legal opinion, and they are not a finding of compliance or breach. Everything below was observed on a local test store. A merchant's live store must be checked separately.

## Summary

| Control | Status | Basis |
|---|---|---|
| `PDPA-S9-ACCESS-001` Staff access to orders | **Verified** | Live: 13 probes; the agent's prediction matched every one |
| `PDPA-S9-EXPORT-001` Export and backup permissions | **Verified** | Live: 17 probes, 0 mismatches. The live negative control turned it into Risk found as expected. |
| `PDPA-S9-CRYPTO-001` Database and backup encryption at rest | **Needs evidence** | Live: the software layers are confirmed unencrypted, and no host or storage evidence is available locally |

Nothing in the three controls above is simulated. The encryption fixtures in the last section are **SIMULATED** and labelled as such.

## 1. Staff access to orders: Verified

**Question:** Can a Shop Manager view and manage orders while accounts without order permissions can't reach the staff order list? And does the agent's reading of the permission settings match what each account actually gets?

**How it was tested:** The agent predicted each account's access from its role capabilities, such as `edit_others_shop_orders` and `read_private_shop_orders`. The pilot then logged in as each account and tried three things for real:
- open the staff order list (`admin.php?page=wc-orders`)
- list orders through the WooCommerce REST API
- add a note to synthetic order #19, then delete it

| Account | Role | Order list | Orders API | Add note | Agent prediction matched |
|---|---|---|---|---|---|
| pilot_admin | Administrator | allowed (HTTP 200, list rendered) | allowed (sees 30 orders) | allowed (201, note removed) | yes |
| pilot_manager | Shop Manager | allowed (HTTP 200, list rendered) | allowed (sees 30 orders) | allowed (201, note removed) | yes |
| pilot_editor | Editor | denied (error page, no customer data in response) | denied (403) | denied (403) | yes |
| pilot_customer | Customer | denied (error page, no customer data in response) | denied (403) | denied (403) | yes |
| not logged in | - | denied (redirect to login) | - | - | yes |

**Evidence:**
- Role capabilities from wp-cli: only `administrator` and `shop_manager` hold any order capability. No other role on the site does.
- The live HTTP results per account are shown above.
- WooCommerce answers a non-staff account's request for the order list with an HTTP 500 error page that has an empty message. The pilot confirmed the response holds no order or customer data, so this counts as a denial.

**Next action:**
- Keep order access limited to Administrator and Shop Manager.
- Review who holds those roles every quarter, and remove leavers the same day.
- Rerun the pilot after adding any plugin that creates roles.

## 2. Export and backup permissions: Verified

**Question:** Who can create or download an order export and a backup, and who can reach the stored copies? The evidence is to be the permission settings plus redacted file metadata.

**Tools:** Advanced Order Export for WooCommerce exports orders. UpdraftPlus makes backups.

**Permission settings, as each plugin enforces them:**
- **Export:** the export menu and download endpoint admit any account with `manage_woocommerce`, `export_woocommerce_orders` or `view_woocommerce_reports`. No filter overrides this.
- **Backup:** the backup page and backup download require `manage_options` plus an `updraftplus_download` nonce. No filter overrides this.

**Test files:**
- **Synthetic order export:** 30 orders, `orders.xlsx`, 16,208 bytes, 55 rows (one per order line), 38 columns. Only metadata was kept; the contents were never stored.
- **Test backup:** a database-only UpdraftPlus backup, about 120 KB `.gz` (each run makes a new one; UpdraftPlus keeps the latest two), in `wp-content/updraft/`. Files are mode 0644 and owned by the web server user.

| Account | Download export | Open backup tool | Download backup (with valid nonce) | Agent prediction matched |
|---|---|---|---|---|
| pilot_admin | allowed | allowed | allowed (gzip, size matches stored copy) | yes |
| pilot_manager | allowed | denied (403) | denied ("Unauthorised.") | yes |
| pilot_editor | denied ("You can not do it") | denied (403) | denied ("Unauthorised.") | yes |
| pilot_customer | denied ("You can not do it") | denied (403) | denied ("Unauthorised.") | yes |
| not logged in | denied (HTTP 400) | - | - | yes |

Non-admin accounts were given a *valid* backup nonce minted for their own session. That proves the capability check, not just a missing nonce, is what stops them.

**Stored copies:**

| Copy | Where it lives | Observed |
|---|---|---|
| Order export | Streamed to the browser, then deleted from the server | No export files in `/tmp` or the plugin's `tmp/` folder before or after 4 export attempts. The plugin's `tmp/` URL returns 403. |
| Backup | `wp-content/updraft/`, inside the web root | Folder listing, backup file and backup logs all return **403** without logging in, because the folder has a `deny from all` `.htaccess`. No remote storage is configured, so the copies stay on the web server. |

**Negative control (live, deliberate, reverted):**
1. The pilot granted the editor role `view_woocommerce_reports` and reran this check.
2. The check reported **Risk found**: "pilot_editor (editor) could download an order export, which the policy reserves for administrator, shop_manager".
3. The change was reverted, and the pilot confirmed it was gone.

This shows the check detects a real permission slip on the store rather than always passing. It also shows that granting the reports capability silently grants order exports too, because the export tool treats it as export permission.

**Observations (not risks on their own):**
- The export download endpoint accepts requests with no nonce. The file only goes to the logged-in staff member's own browser, so the impact is low. Still, a forged link can make a staff member's browser start an export.
- The backups depend on Apache honouring `.htaccess`. On Nginx or LiteSpeed hosting the same folder may be downloadable.

**Next action:**
- Keep exports limited to Administrator and Shop Manager, and backups to Administrator.
- Don't hand out `view_woocommerce_reports` as "read-only reporting": it also grants order exports.
- On non-Apache hosting, confirm a deny rule for `wp-content/updraft/`, or send backups to remote storage and keep fewer local copies.
- Delete downloaded exports from staff devices after use.

## 3. Database and backup encryption at rest: Needs evidence

**Question:** Is there host or storage evidence that the database volume and the backups are encrypted at rest? If it isn't available locally, the answer is "Needs evidence".

| Asset | Software layer (live) | Storage layer (live) | Verdict |
|---|---|---|---|
| Database | **Unencrypted:** MariaDB `innodb_encrypt_tables=OFF`, `innodb_encrypt_log=OFF`, `aria_encrypt_tables=OFF`, no key-management plugin | **Unknown:** the volume is Docker `local` driver with no encryption options, in Docker Desktop's virtual disk on drive C:. The BitLocker status (`manage-bde -status C:`) needs an administrator prompt and could not be read. | unproven |
| Backups | **Unencrypted:** database backups are `.gz`, not `.crypt`, and no encryption phrase is set. Backup encryption is an UpdraftPlus Premium feature. | **Unknown:** same disk as above (`wp_data` volume) | unproven |

The software layers are confirmed unencrypted, and the storage layer can't be confirmed either way. So this is **Needs evidence**, not Risk found: if the host disk is encrypted, both assets are covered.

**Next action:**
- Get storage evidence from whoever runs the host. Examples: `manage-bde -status` run as administrator, a LUKS status for the Docker data disk, or the cloud volume and bucket encryption settings.
- Rerun the pilot with that evidence in place.
- If no storage encryption exists, turn on disk or volume encryption, or MariaDB data-at-rest encryption plus encrypted backups.

### Fixture validation (SIMULATED)

These labelled fixtures test how the agent handles confirmed and missing evidence. They say nothing about the live store. Every fixture must carry a `SIMULATED FIXTURE` label, or the loader refuses it. Its evidence is always flagged as simulated in reports.

| Fixture | Scenario | Expected | Got |
|---|---|---|---|
| `confirmed-storage-encryption` | LUKS-encrypted data disk, backups in an encrypted bucket | Verified | Verified |
| `confirmed-unencrypted` | Host disk fully decrypted, and neither MariaDB nor the backups encrypt | Risk found | Risk found |
| `db-encrypted-backups-missing` | MariaDB encryption on; backups plain with no storage evidence | Needs evidence | Needs evidence |
| `missing-host-evidence` | Software unencrypted, no host evidence (typical shared hosting) | Needs evidence | Needs evidence |

## Limits of this pilot

- **The test store is not a merchant's store.** Hosting, the web server (Apache here), plugins and custom roles all change the results. Rerun the pilot against a staging copy of each merchant's site.
- **Only the free editions were tested.** The Pro and Premium editions of both plugins add scheduled exports, emailing and FTP, and encrypted backups. Each of those adds storage locations this pilot does not cover.
- **Section 9 needs more than these three checks.** It also covers areas such as staff training, physical security, retention and secure disposal, which these checks do not.

## Reproduce

See [README.md](README.md). In short, from `woo-store/`, run:

```powershell
npm run store:up
```

then:

```powershell
npm run pilot:negative
```
