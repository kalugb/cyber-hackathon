import { createHash } from "node:crypto";
import { inflateRawSync } from "node:zlib";

/** Reads one entry out of a zip archive (an .xlsx is a zip). Enough for the pilot; not a general zip library. */
export function zipEntry(buf: Buffer, name: string): Buffer | null {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65_557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return null;
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count && buf.readUInt32LE(p) === 0x02014b50; n++) {
    const method = buf.readUInt16LE(p + 10);
    const size = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const local = buf.readUInt32LE(p + 42);
    if (buf.toString("utf8", p + 46, p + 46 + nameLen) === name) {
      const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
      const data = buf.subarray(start, start + size);
      return method === 8 ? inflateRawSync(data) : method === 0 ? Buffer.from(data) : null;
    }
    p += 46 + nameLen + extraLen + commentLen;
  }
  return null;
}

export type FileMeta = { filename: string; content_type: string; bytes: number; sha256: string; rows?: number; columns?: number };

/**
 * Redacted metadata for a downloaded export: size, a hash prefix, and for a
 * spreadsheet its row and column counts. Never any cell values.
 */
export function exportMeta(bytes: Buffer, contentType: string, disposition: string): FileMeta {
  const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? "(none)";
  const meta: FileMeta = {
    filename,
    content_type: contentType,
    bytes: bytes.length,
    sha256: createHash("sha256").update(bytes).digest("hex").slice(0, 12),
  };
  if (/\.xlsx$/i.test(filename) || bytes.subarray(0, 2).toString() === "PK") {
    const sheet = zipEntry(bytes, "xl/worksheets/sheet1.xml")?.toString("utf8");
    if (sheet) {
      const rows = sheet.match(/<row\b[\s\S]*?<\/row>/g) ?? [];
      meta.rows = Math.max(0, rows.length - 1); // minus the header row
      meta.columns = rows[0] ? (rows[0].match(/<c\b/g) ?? []).length : 0;
    }
  } else if (/\.csv$/i.test(filename)) {
    const lines = bytes.toString("utf8").split(/\r?\n/).filter(Boolean);
    meta.rows = Math.max(0, lines.length - 1);
    meta.columns = lines[0] ? lines[0].split(",").length : 0;
  }
  return meta;
}
