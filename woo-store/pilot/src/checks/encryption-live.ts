import { execFileSync } from "node:child_process";
import type { EncryptionEvidence, LayerEvidence } from "../encryption.js";
import type { Facts } from "../facts.js";

const run = (cmd: string, args: string[]) => {
  try {
    return { ok: true, out: execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 20_000 }) };
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; message: string };
    return { ok: false, out: `${err.stdout ?? ""}${err.stderr ?? ""}` || err.message };
  }
};

/** Driver and options of a compose volume, from `docker volume inspect`. */
function volumeInfo(volume: string): string {
  const r = run("docker", ["volume", "inspect", `caas-woo-pilot_${volume}`, "--format", "driver={{.Driver}} options={{json .Options}}"]);
  return r.ok ? r.out.trim() : "volume not found";
}

/**
 * Storage layer evidence for this machine. Docker Desktop keeps volumes in a
 * virtual disk on the host's drive, so the host disk's encryption is what
 * protects them. On Windows that is BitLocker, which can only be read with
 * administrator rights; without them the evidence is "unknown".
 */
function hostStorage(): LayerEvidence {
  const engine = run("docker", ["info", "--format", "{{.OperatingSystem}}"]).out.trim();
  const volumes = `db_data: ${volumeInfo("db_data")}; wp_data: ${volumeInfo("wp_data")}`;
  if (process.platform === "win32") {
    const drive = (process.env.LOCALAPPDATA ?? "C:").slice(0, 2);
    const bde = run("manage-bde", ["-status", drive]);
    const text = bde.out;
    if (bde.ok && /Protection On/i.test(text) && /Fully Encrypted/i.test(text)) {
      return { state: "encrypted", source: `host: manage-bde -status ${drive}`, detail: `BitLocker fully encrypted, protection on; ${engine} keeps volumes on ${drive}; ${volumes}` };
    }
    if (bde.ok && /Fully Decrypted|Protection Off/i.test(text)) {
      return { state: "unencrypted", source: `host: manage-bde -status ${drive}`, detail: `BitLocker off or decrypted on ${drive}; ${engine}; ${volumes}` };
    }
    return {
      state: "unknown",
      source: `host: manage-bde -status ${drive}`,
      detail: `BitLocker status not readable (${/elevat|administrator|denied/i.test(text) ? "needs an administrator prompt" : text.trim().split(/\r?\n/)[0]?.slice(0, 80) || "no output"}); ${engine}; ${volumes}`,
    };
  }
  if (process.platform === "linux") {
    const r = run("lsblk", ["-o", "NAME,TYPE,MOUNTPOINT", "-n"]);
    const crypt = r.ok && /\bcrypt\b/.test(r.out);
    return {
      state: crypt ? "encrypted" : "unknown",
      source: "host: lsblk",
      detail: `${crypt ? "a dm-crypt (LUKS) device is present; confirm it holds /var/lib/docker" : "no LUKS device evidence"}; ${volumes}`,
    };
  }
  return { state: "unknown", source: "host storage", detail: `no collector for ${process.platform}; ${engine}; ${volumes}` };
}

/** Live encryption-at-rest evidence: MariaDB settings, UpdraftPlus backup format, and the host disk underneath. */
export function collectEncryptionEvidence(facts: Facts): EncryptionEvidence {
  const v = facts.mariadb.variables;
  const dbOn = v.innodb_encrypt_tables && v.innodb_encrypt_tables !== "OFF" && facts.mariadb.encryption_plugins.length > 0;
  const database: LayerEvidence = {
    state: dbOn ? "encrypted" : "unencrypted",
    source: "MariaDB server variables (wp-cli)",
    detail: `MariaDB ${v.version ?? "?"}: innodb_encrypt_tables=${v.innodb_encrypt_tables ?? "?"}, innodb_encrypt_log=${v.innodb_encrypt_log ?? "?"}, aria_encrypt_tables=${v.aria_encrypt_tables ?? "?"}, key management plugins: ${facts.mariadb.encryption_plugins.join(", ") || "none"}`,
  };

  const up = facts.updraft;
  const dbFiles = up?.files.filter((f) => /^backup_.*-db\d*\.(gz|gz\.crypt|crypt)$/.test(f.name)) ?? [];
  const allCrypt = dbFiles.length > 0 && dbFiles.every((f) => f.name.endsWith(".crypt"));
  const backups: LayerEvidence = up
    ? {
        state: dbFiles.length === 0 ? "unknown" : allCrypt ? "encrypted" : "unencrypted",
        source: "UpdraftPlus backup files and settings (wp-cli)",
        detail: `${dbFiles.length} database backup file(s), ${dbFiles.filter((f) => f.name.endsWith(".crypt")).length} encrypted (.crypt); encryption phrase set: ${up.encryption_phrase_set ? "yes" : "no"} (database encryption is an UpdraftPlus Premium feature)`,
      }
    : { state: "unknown", source: "UpdraftPlus", detail: "UpdraftPlus not active" };

  const storage = hostStorage();
  return {
    database: { software: database, storage },
    backups: { software: backups, storage: { ...storage, detail: `backups are stored in ${up?.dir ?? "?"} on the wp_data volume; ${storage.detail}` } },
  };
}
