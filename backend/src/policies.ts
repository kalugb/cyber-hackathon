import { execFile } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { parse } from "yaml";
import { z } from "zod";

const run = promisify(execFile);
const EXTRACTOR_DIR = fileURLToPath(new URL("../../rules-extractor", import.meta.url));

const record = z.object({
  id: z.string(),
  title: z.string(),
  source_doc: z.string(),
  source_page: z.number().int(),
  source_quote: z.string(),
  check_type: z.enum(["automated", "manual"]),
  check: z.string(),
  severity: z.enum(["high", "medium", "low"]),
});
export type PolicyRecord = z.infer<typeof record>;

export const isPdf = (b: unknown): b is Buffer => Buffer.isBuffer(b) && b.subarray(0, 5).toString() === "%PDF-";

/**
 * Runs the rules-extractor CLI on an uploaded PDF. It calls the LLM, so this takes minutes for long documents.
 * shortcut: runs inside the request; move to the job queue if proxies time out.
 */
export async function extractPolicy(pdf: Buffer, sourceDoc: string) {
  const dir = await mkdtemp(join(tmpdir(), "policy-"));
  try {
    const file = join(dir, "in.pdf");
    await writeFile(file, pdf);
    // execFile with an argv array: no shell, and "=" keeps a name starting with "-" from being read as a flag.
    await run(process.env.PYTHON ?? "python", ["-m", "rules_extractor.cli", file, `--source-doc=${sourceDoc}`, `--out=${dir}`], {
      cwd: EXTRACTOR_DIR,
      timeout: 15 * 60_000,
      maxBuffer: 10_000_000,
    });
    const files = await readdir(dir);
    const ok = files.find((f) => f.endsWith(".yaml") && !f.endsWith(".rejected.yaml"));
    const bad = files.find((f) => f.endsWith(".rejected.yaml"));
    if (!ok) throw new Error("extractor wrote no output");
    const accepted = z.array(record).parse(parse(await readFile(join(dir, ok), "utf8")) ?? []);
    const rejected = bad ? ((parse(await readFile(join(dir, bad), "utf8")) as unknown[] | null) ?? []).length : 0;
    return { accepted, rejected };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
