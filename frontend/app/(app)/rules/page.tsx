import { orgRules } from "@/lib/orgRules";
import Policies from "@/components/Policies";

export default function Rules() {
  return (
    <main className="max-w-3xl space-y-6 p-6">
      <h1 className="text-2xl font-bold">Organisation rules</h1>
      <ul className="space-y-4">
        {orgRules.map((r) => (
          <li key={r.id} className="space-y-2 rounded-xl border bg-white p-5">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-semibold">{r.title}</h2>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs">{r.severity}</span>
            </div>
            <p className="text-sm text-slate-600">{r.description}</p>
            <p className="text-sm"><span className="font-medium">How to fix:</span> {r.fix_hint}</p>
            <p className="text-xs text-slate-500">{r.id} · {r.ref}</p>
          </li>
        ))}
      </ul>
      <Policies />
    </main>
  );
}
