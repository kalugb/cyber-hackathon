import { orgRules } from "@/lib/orgRules";
import Policies from "@/components/Policies";

export default function Rules() {
  return (
    <main className="page">
      <h1 className="h1">Organisation rules</h1>
      <ul className="space-y-4">
        {orgRules.map((r) => (
          <li key={r.id} className="card space-y-2">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-semibold text-ink">{r.title}</h2>
              <span className={`badge-${r.severity}`}>{r.severity}</span>
            </div>
            <p className="text-sm text-muted">{r.description}</p>
            <p className="text-sm"><span className="font-medium text-ink">How to fix:</span> {r.fix_hint}</p>
            <p className="font-mono text-xs text-muted">{r.id} · {r.ref}</p>
          </li>
        ))}
      </ul>
      <Policies />
    </main>
  );
}
