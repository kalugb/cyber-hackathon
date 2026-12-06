import { z } from "zod";
import type { ToolHit } from "./index.js";

const report = z.object({
  results: z.array(z.object({ check_id: z.string(), path: z.string(), start: z.object({ line: z.number() }), extra: z.object({ message: z.string() }) })),
});

// check_id is prefixed with the config path (worker.semgrep.plaintext-password); our rule ids contain no dots.
export const parseSemgrep = (json: unknown): ToolHit[] =>
  report.parse(json).results.map((r) => ({ id: r.check_id.split(".").pop()!, evidence: `${r.path}:${r.start.line}: ${r.extra.message}` }));
