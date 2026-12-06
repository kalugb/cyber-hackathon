import type { Account } from "../config.js";
import { userFacts, type Facts } from "../facts.js";
import type { ControlResult, EvidenceItem, Rule } from "../types.js";
import { classifyAdminPage, WpSession } from "../wp.js";
import { probe, statusFromProbes, stripProbe, type Probe } from "./common.js";

const ORDERS_PAGE = "/wp-admin/admin.php?page=wc-orders";
const ORDERS_MARKER = /woocommerce-layout__header-heading[^>]*>\s*Orders|id="wc-orders-filter"/;

/**
 * Control 1: staff access to orders.
 * The agent predicts each account's access from its role capabilities (the
 * permission settings), then logs in as that account and checks what the
 * store really shows: the staff order list, the order API, and adding a note
 * to a synthetic order (removed again straight after).
 */
export async function checkStaffAccess(rule: Rule, facts: Facts, base: string, accounts: Account[]): Promise<ControlResult> {
  const policy = rule.policy.order_staff_roles;
  const target = facts.synthetic_order_ids[0];
  const evidence: EvidenceItem[] = [
    {
      source: "wp-cli: role capabilities",
      observed: Object.entries(facts.roles)
        .map(([role, caps]) => `${role}: ${caps.filter((c) => /shop_orders|manage_woocommerce/.test(c)).join(", ") || "no order capabilities"}`)
        .join("; "),
    },
    { source: "wp-cli: WooCommerce order storage", observed: facts.hpos ? "HPOS (custom order tables); staff list at admin.php?page=wc-orders" : "legacy posts storage" },
    { source: "wp-cli: synthetic orders", observed: `${facts.synthetic_order_ids.length} orders tagged _caas_synthetic=1` },
  ];
  const probes: Probe[] = [];

  for (const a of accounts) {
    const u = userFacts(facts, a.user);
    const caps = u?.caps ?? {};
    const s = new WpSession(base, a.user);
    if (!(await s.login(a.user, a.password))) {
      for (const capability of ["open the staff order list", "list orders through the API", "add a note to a synthetic order"]) {
        probes.push(probe({ account: a.user, role: a.role, capability, agent_expected: false, actual: "error", policy_roles: policy, observed: "login failed" }));
      }
      continue;
    }

    // 1. Staff order list page.
    const page = await s.request(ORDERS_PAGE);
    const pageVerdict = classifyAdminPage(page, ORDERS_MARKER);
    const leaked = /SYNTHETIC TEST ORDER|Jalan Contoh/.test(page.body);
    probes.push(
      probe({
        account: a.user,
        role: a.role,
        capability: "open the staff order list",
        agent_expected: !!caps.edit_others_shop_orders,
        actual: pageVerdict === "denied" && leaked ? "allowed" : pageVerdict,
        policy_roles: policy,
        observed: `HTTP ${page.status}${page.location ? ` -> ${new URL(page.location, base).pathname}` : ""}; order list ${pageVerdict === "allowed" ? "rendered" : "not rendered"}; customer data in response: ${leaked ? "yes" : "no"}`,
      }),
    );

    // 2 + 3. REST API: list orders, then add and delete a note on a synthetic order.
    const nonce = await s.restNonce();
    const list = await s.rest("/wc/v3/orders?per_page=1", {}, nonce);
    const total = list.headers.get("x-wp-total");
    probes.push(
      probe({
        account: a.user,
        role: a.role,
        capability: "list orders through the API",
        agent_expected: !!caps.read_private_shop_orders,
        actual: list.status === 200 ? "allowed" : [401, 403].includes(list.status) ? "denied" : "error",
        policy_roles: policy,
        observed: `HTTP ${list.status}${total ? `; X-WP-Total ${total}` : ""}`,
      }),
    );

    const note = await s.rest(
      `/wc/v3/orders/${target}/notes`,
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ note: "CaaS pilot access test on a synthetic order (removed automatically)" }) },
      nonce,
    );
    let cleanup = "";
    if (note.status === 201) {
      const id = JSON.parse(note.body).id;
      const del = await s.rest(`/wc/v3/orders/${target}/notes/${id}?force=true`, { method: "DELETE" }, nonce);
      cleanup = `; test note removed: ${del.status === 200 ? "yes" : `no (HTTP ${del.status})`}`;
    }
    probes.push(
      probe({
        account: a.user,
        role: a.role,
        capability: "add a note to a synthetic order",
        agent_expected: !!caps.edit_shop_orders && !!caps.edit_others_shop_orders,
        actual: note.status === 201 ? "allowed" : [401, 403].includes(note.status) ? "denied" : "error",
        policy_roles: policy,
        observed: `HTTP ${note.status} on order #${target}${cleanup}`,
      }),
    );
  }

  const anon = new WpSession(base, "anonymous");
  const anonPage = await anon.request(ORDERS_PAGE);
  probes.push(
    probe({
      account: "(not logged in)",
      role: "anonymous",
      capability: "open the staff order list",
      agent_expected: false,
      actual: classifyAdminPage(anonPage, ORDERS_MARKER),
      policy_roles: policy,
      observed: `HTTP ${anonPage.status}${anonPage.location ? ` -> ${new URL(anonPage.location, base).pathname}` : ""}`,
    }),
  );

  for (const p of probes) evidence.push({ source: `live HTTP as ${p.account}: ${p.capability}`, observed: p.observed });

  const { status, reasons } = statusFromProbes(probes);
  if (reasons.length) evidence.push({ source: "agent assessment", observed: reasons.join(" | ") });

  return {
    control_id: rule.id,
    title: rule.title,
    ref: rule.ref,
    status,
    evidence,
    comparisons: probes.map(stripProbe),
    next_action:
      status === "Verified"
        ? `Keep order access limited to ${policy.join(" and ")}. Review who holds those roles every quarter and remove leavers the same day.`
        : status === "Risk found"
          ? `${rule.fix_hint} Then rerun the pilot.`
          : "Explain each mismatch between predicted and observed access (custom role, plugin or filter) and rerun.",
    simulated: false,
  };
}
