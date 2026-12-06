import type { ControlResult, EvidenceItem, Rule, Status } from "./types.js";

export type LayerState = "encrypted" | "unencrypted" | "unknown";

export type LayerEvidence = {
  state: LayerState;
  source: string;
  detail: string;
  simulated?: boolean;
};

/**
 * Evidence for encryption at rest. Each asset can be protected by its own
 * software layer (MariaDB data-at-rest encryption, an encrypted backup format)
 * or by the storage underneath (BitLocker, LUKS, an encrypted cloud volume).
 */
export type EncryptionEvidence = {
  database: { software: LayerEvidence; storage: LayerEvidence };
  backups: { software: LayerEvidence; storage: LayerEvidence };
};

type AssetVerdict = "covered" | "exposed" | "unproven";

/** An asset is covered if any layer is encrypted, exposed if every layer is confirmed unencrypted, otherwise unproven. */
export function assessAsset(layers: { software: LayerEvidence; storage: LayerEvidence }): AssetVerdict {
  const states = [layers.software.state, layers.storage.state];
  if (states.includes("encrypted")) return "covered";
  if (states.every((s) => s === "unencrypted")) return "exposed";
  return "unproven";
}

export function classifyEncryption(rule: Rule, ev: EncryptionEvidence): ControlResult {
  const verdicts = { database: assessAsset(ev.database), backups: assessAsset(ev.backups) };
  const values = Object.values(verdicts);
  const status: Status = values.includes("exposed") ? "Risk found" : values.includes("unproven") ? "Needs evidence" : "Verified";

  const evidence: EvidenceItem[] = [];
  for (const asset of ["database", "backups"] as const) {
    for (const layer of ["software", "storage"] as const) {
      const l = ev[asset][layer];
      evidence.push({
        source: `${asset} / ${layer} layer: ${l.source}`,
        observed: `${l.state} - ${l.detail}`,
        ...(l.simulated ? { simulated: true } : {}),
      });
    }
    evidence.push({ source: `${asset} verdict`, observed: verdicts[asset] });
  }

  const unproven = (Object.keys(verdicts) as (keyof typeof verdicts)[]).filter((k) => verdicts[k] === "unproven");
  const exposed = (Object.keys(verdicts) as (keyof typeof verdicts)[]).filter((k) => verdicts[k] === "exposed");
  const next_action =
    status === "Verified"
      ? "Keep the encryption evidence on file and recheck it after any hosting or storage change."
      : status === "Risk found"
        ? `Encrypt the ${exposed.join(" and ")} at rest: turn on disk or volume encryption, or MariaDB data-at-rest encryption and encrypted backups, then rerun the check.`
        : `Ask the host or storage owner for encryption evidence covering the ${unproven.join(" and ")} (for example a BitLocker or LUKS status report, or the cloud volume's encryption setting), then rerun with that evidence.`;

  return {
    control_id: rule.id,
    title: rule.title,
    ref: rule.ref,
    status,
    evidence,
    next_action,
    simulated: evidence.some((e) => e.simulated),
  };
}
