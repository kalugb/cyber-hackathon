import { z } from "zod";
import type { ToolHit } from "./index.js";

const report = z.object({
  Results: z
    .array(z.object({ Target: z.string(), Misconfigurations: z.array(z.object({ ID: z.string(), Message: z.string(), CauseMetadata: z.object({ StartLine: z.number().optional() }) })).optional() }))
    .optional(),
});

export const parseTrivy = (json: unknown): ToolHit[] =>
  (report.parse(json).Results ?? []).flatMap((r) =>
    (r.Misconfigurations ?? []).map((m) => ({ id: m.ID, evidence: `${r.Target}:${m.CauseMetadata.StartLine ?? 1}: ${m.Message}` })),
  );
