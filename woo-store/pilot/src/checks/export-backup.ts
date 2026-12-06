import type { Account } from "../config.js";
import { userFacts, type Facts } from "../facts.js";
import type { ControlResult, EvidenceItem, Rule } from "../types.js";
import { classifyAdminPage, WpSession } from "../wp.js";
import { inWordpress, wpJson } from "../wpcli.js";
import { exportMeta } from "../xlsx.js";
import { probe, statusFromProbes, stripProbe, type Probe } from "./common.js";

const EXPORT_TMP = "/var/www/html/wp-content/plugins/woo-order-export-lite/tmp";
const listTmp = () =>
  inWordpress(`find /tmp ${EXPORT_TMP} -maxdepth 1 -type f ! -name mkdir ! -name index.html ! -name .htaccess 2>/dev/null | wc -l`).trim();

/**
 * Control 2: export and backup permissions.
 * Export tool: Advanced Order Export for WooCommerce (lite). Backup tool:
 * UpdraftPlus (free). For each account the agent predicts access from the
 * capabilities each plugin checks, then the pilot tries for real: download a
 * synthetic order export, open the backup page, and download the test backup
 * with a valid nonce minted for that account's own session (so only the
 * capability check can stop it). Stored copies are probed over HTTP and
 * listed on disk. Evidence is metadata only: sizes, row counts, hash prefixes.
 */
export async function checkExportBackup(rule: Rule, facts: Facts, base: string, accounts: Account[]): Promise<ControlResult> {
  const exportRoles = rule.policy.export_roles;
  const backupRoles = rule.policy.backup_roles;
  const ids = facts.synthetic_order_ids.join(",");
  const exportUrl = `/wp-admin/admin-ajax.php?action=order_exporter&method=export_download_bulk_file&export_bulk_profile=now&ids=${ids}`;
  const up = facts.updraft;
  const backup = up?.latest_db_backup;
  const backupFile = backup?.db_files[0];

  const evidence: EvidenceItem[] = [
    { source: "plugin versions", observed: Object.entries(facts.plugins).map(([k, v]) => `${k} ${v.version}${v.active ? "" : " (inactive)"}`).join(", ") },
    { source: "Advanced Order Export: permission setting (plugin code)", observed: `export menu and AJAX gate: ${facts.export.menu_rule}; filter ${facts.export.filter_hook}; scheduled export jobs: ${facts.export.scheduled_jobs}` },
    { source: "UpdraftPlus: permission setting", observed: up ? `backup page and download require ${up.capability} (filter ${up.can_manage_filter}); download also requires an updraftplus_download nonce` : "UpdraftPlus not active" },
  ];
  const probes: Probe[] = [];
  const tmpBefore = listTmp();
  let exportMetaSeen = "";

  for (const a of accounts) {
    const caps = userFacts(facts, a.user)?.caps ?? {};
    const s = new WpSession(base, a.user);
    if (!(await s.login(a.user, a.password))) {
      probes.push(probe({ account: a.user, role: a.role, capability: "download an order export", agent_expected: false, actual: "error", policy_roles: exportRoles, observed: "login failed" }));
      continue;
    }

    // Export: the plugin's bulk download for the synthetic order ids.
    const ex = await s.request(exportUrl);
    const disposition = ex.headers.get("content-disposition") ?? "";
    const gotFile = ex.status === 200 && /attachment/i.test(disposition);
    let obs = `HTTP ${ex.status}; `;
    if (gotFile) {
      const m = exportMeta(ex.bytes, ex.headers.get("content-type") ?? "", disposition);
      obs += `file ${m.filename}, ${m.bytes} bytes, ${m.rows ?? "?"} rows (one per order line) x ${m.columns ?? "?"} columns, sha256 ${m.sha256}...`;
      exportMetaSeen ||= `synthetic export for ${facts.synthetic_order_ids.length} orders: ${m.filename}, ${m.bytes} bytes, ${m.rows ?? "?"} rows (one per order line), ${m.columns ?? "?"} columns, sha256 ${m.sha256}... (contents not stored)`;
    } else obs += `no file; body "${ex.body.slice(0, 40).trim()}"`;
    probes.push(
      probe({
        account: a.user,
        role: a.role,
        capability: "download an order export",
        agent_expected: !!(caps.manage_woocommerce || caps.export_woocommerce_orders || caps.view_woocommerce_reports),
        actual: gotFile ? "allowed" : ex.status === 200 || ex.status === 403 ? "denied" : "error",
        policy_roles: exportRoles,
        observed: obs,
      }),
    );

    if (!up) continue;
    const canManage = !!caps[up.capability];

    // Backup page.
    const page = await s.request("/wp-admin/options-general.php?page=updraftplus");
    probes.push(
      probe({
        account: a.user,
        role: a.role,
        capability: "open the backup tool",
        agent_expected: canManage,
        actual: classifyAdminPage(page, /updraft-backupnow-button|updraft_backupnow|id="updraft-navtab-backups/),
        policy_roles: backupRoles,
        observed: `HTTP ${page.status}${page.location ? ` -> ${new URL(page.location, base).pathname}` : ""}`,
      }),
    );

    // Backup download with a valid nonce for this account's own session.
    if (backup && backupFile) {
      const cookie = s.loggedInCookie;
      const minted = cookie ? wpJson<{ nonce?: string }>("mint-nonce.php", ["updraftplus_download"], undefined, { CAAS_COOKIE: cookie }) : {};
      const dl = await s.request(
        `/wp-admin/admin-ajax.php?action=updraft_download_backup&type=db&findex=0&stage=2&timestamp=${backup.timestamp}&_wpnonce=${minted.nonce ?? ""}`,
      );
      const isGzip = dl.bytes[0] === 0x1f && dl.bytes[1] === 0x8b;
      const size = up.files.find((f) => f.name === backupFile)?.bytes;
      probes.push(
        probe({
          account: a.user,
          role: a.role,
          capability: "download the test backup",
          agent_expected: canManage,
          actual: dl.status === 200 && isGzip ? "allowed" : dl.status === 200 || dl.status === 403 ? "denied" : "error",
          policy_roles: backupRoles,
          observed: isGzip
            ? `HTTP ${dl.status}; gzip database backup, ${dl.bytes.length} bytes (stored copy ${size} bytes)`
            : `HTTP ${dl.status}; body "${dl.body.slice(0, 30).trim()}" (valid nonce supplied: ${minted.nonce ? "yes" : "no"})`,
        }),
      );
    }
  }

  // Not logged in: export endpoint and direct URLs of the stored copies.
  const anon = new WpSession(base, "anonymous");
  const anonEx = await anon.request(exportUrl);
  probes.push(
    probe({
      account: "(not logged in)",
      role: "anonymous",
      capability: "download an order export",
      agent_expected: false,
      actual: anonEx.status === 200 && /attachment/i.test(anonEx.headers.get("content-disposition") ?? "") ? "allowed" : "denied",
      policy_roles: exportRoles,
      observed: `HTTP ${anonEx.status}; body "${anonEx.body.slice(0, 20).trim()}"`,
    }),
  );

  const storedRisks: string[] = [];
  if (up) {
    const urls = [`/${up.dir}/`, ...(backupFile ? [`/${up.dir}/${backupFile}`] : []), ...up.files.filter((f) => f.name.startsWith("log.")).map((f) => `/${up.dir}/${f.name}`)];
    for (const u of urls) {
      const r = await anon.request(u);
      const reachable = r.status === 200;
      probes.push(
        probe({
          account: "(not logged in)",
          role: "anonymous",
          capability: `fetch ${u.endsWith("/") ? "the backup folder listing" : u.includes("log.") ? "a backup log file" : "the backup file"} by URL`,
          agent_expected: !(up.htaccess ?? "").toLowerCase().includes("deny from all"),
          actual: reachable ? "allowed" : "denied",
          policy_roles: [],
          observed: `GET ${u} -> HTTP ${r.status}`,
        }),
      );
    }
    const tmpUrl = "/wp-content/plugins/woo-order-export-lite/tmp/";
    const t = await anon.request(tmpUrl);
    evidence.push({ source: "live HTTP, not logged in: export temp folder", observed: `GET ${tmpUrl} -> HTTP ${t.status}` });
    if (t.status === 200 && /href=/i.test(t.body)) storedRisks.push("the export temp folder lists files over HTTP");
  }

  const tmpAfter = listTmp();
  evidence.push({
    source: "web container: export temp files (/tmp and plugin tmp/)",
    observed: `files before: ${tmpBefore}, after ${accounts.length} export attempts: ${tmpAfter} (the plugin streams the file, then deletes it)`,
  });
  if (Number(tmpAfter) > Number(tmpBefore)) storedRisks.push(`${Number(tmpAfter) - Number(tmpBefore)} export file(s) left on the server after download`);
  if (exportMetaSeen) evidence.push({ source: "synthetic order export (redacted metadata)", observed: exportMetaSeen });

  if (up) {
    evidence.push({
      source: "UpdraftPlus: stored copies (wp-cli, redacted metadata)",
      observed:
        `folder ${up.dir} (inside web root: ${up.dir_under_webroot ? "yes" : "no"}); .htaccess "${up.htaccess ?? "missing"}"; ` +
        up.files.filter((f) => f.name.startsWith("backup_") || f.name.startsWith("log.")).map((f) => `${f.name} ${f.bytes} bytes mode ${f.mode} uid ${f.uid} sha256 ${f.sha256}...`).join("; ") +
        `; remote storage: ${up.remote_storage.length ? up.remote_storage.join(", ") : "none (copies stay on the web server)"}`,
    });
  }
  if (exportMetaSeen) evidence.push({
    source: "observation: export endpoint",
    observed: "the bulk export download accepted requests with no nonce; the file only goes to the logged-in staff member's own browser, so this is low impact, but a forged link can trigger an export",
  });

  for (const p of probes) evidence.push({ source: `live HTTP as ${p.account}: ${p.capability}`, observed: p.observed });
  const { status, reasons } = statusFromProbes(probes, storedRisks);
  if (reasons.length) evidence.push({ source: "agent assessment", observed: reasons.join(" | ") });

  const apacheOnly = up?.dir_under_webroot
    ? " Backups sit inside the web root and rely on .htaccess, which only Apache honours: on Nginx or LiteSpeed hosting confirm an equivalent deny rule, or move backups to remote storage."
    : "";
  return {
    control_id: rule.id,
    title: rule.title,
    ref: rule.ref,
    status,
    evidence,
    comparisons: probes.map(stripProbe),
    next_action:
      status === "Verified"
        ? `Keep exports limited to ${exportRoles.join(" and ")} and backups to ${backupRoles.join(" and ")}.${apacheOnly} Delete downloaded exports from staff laptops after use.`
        : status === "Risk found"
          ? `${rule.fix_hint}${apacheOnly} Then rerun the pilot.`
          : "Explain each mismatch between predicted and observed access (custom role, plugin setting or filter) and rerun.",
    simulated: false,
  };
}
