import type { Edit } from "./llm.js";

export const evidencePath = (e: string) => e.match(/^([\w./@-]+?)(?::\d+)?:\s/)?.[1];

export function renderDiff(edits: Edit[]): string {
  return edits
    .map((e) => `--- ${e.path}\n${e.find.split("\n").map((l) => `- ${l}`).join("\n")}\n${e.replace.split("\n").map((l) => `+ ${l}`).join("\n")}`)
    .join("\n\n");
}

/** Applies edits to current file contents; throws if any edit no longer matches exactly once. */
export function applyEdits(files: Map<string, string>, edits: Edit[]): { path: string; content: string }[] {
  const out = new Map(files);
  for (const e of edits) {
    const cur = out.get(e.path);
    if (cur === undefined || cur.split(e.find).length !== 2) throw new Error(`File ${e.path} changed, re-generate the fix`);
    out.set(e.path, cur.replace(e.find, () => e.replace));
  }
  return [...out].filter(([p, c]) => c !== files.get(p)).map(([path, content]) => ({ path, content }));
}
