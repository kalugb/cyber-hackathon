import { z } from "zod";
import type { ToolHit } from "./index.js";

const report = z.array(z.object({ RuleID: z.string(), File: z.string(), StartLine: z.number(), Description: z.string() }));

/** Parses `gitleaks --report-format json`. Never reads Secret/Match, so no secret value reaches evidence. */
export const parseGitleaks = (json: unknown): ToolHit[] =>
  report.parse(json).map((r) => ({ id: r.RuleID, evidence: `${r.File}:${r.StartLine}: ${r.Description}` }));
