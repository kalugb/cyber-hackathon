"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { supabase } from "@/lib/api";

const icon = (d: string) => (
  <svg viewBox="0 0 24 24" className="size-5 shrink-0" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={d} />
  </svg>
);

const items = [
  { href: "/dashboard", label: "Scan", match: ["/dashboard"], icon: icon("M21 21l-4.3-4.3M10.5 18a7.5 7.5 0 1 1 0-15 7.5 7.5 0 0 1 0 15Z") },
  { href: "/history", label: "Scan history", match: ["/history", "/scans"], icon: icon("M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5M12 7v5l3 2") },
  { href: "/rules", label: "Organisation rules", match: ["/rules"], icon: icon("M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h9") },
  { href: "/settings", label: "Settings", match: ["/settings"], icon: icon("M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z") },
];

export default function Sidebar() {
  const path = usePathname();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");

  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => setEmail(data.user?.email ?? ""));
  }, []);

  return (
    <aside className="border-b border-line bg-surface md:sticky md:top-0 md:flex md:h-screen md:flex-col md:border-r md:border-b-0">
      <div className="flex items-center justify-between p-4 md:p-6">
        <span className="flex items-center gap-2.5 font-bold text-ink">
          <span className="grid size-9 place-items-center rounded-lg bg-primary text-white">
            <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3Z" /><path d="M9 12l2 2 4-4" /></svg>
          </span>
          Compliance Scanner
        </span>
        <button
          className="btn-ghost btn-sm md:hidden"
          aria-expanded={open}
          aria-controls="sidebar-nav"
          onClick={() => setOpen(!open)}
        >
          Menu
        </button>
      </div>
      <nav id="sidebar-nav" aria-label="Main" className={`${open ? "block" : "hidden"} space-y-1 px-3 pb-4 md:block md:flex-1`}>
        {items.map(({ href, label, match, icon }) => {
          const active = match.some((m) => path === m || path.startsWith(`${m}/`));
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              onClick={() => setOpen(false)}
              className={`flex min-h-11 items-center gap-3 rounded-lg px-3 text-sm font-medium transition-colors duration-200 ${active ? "bg-primary-soft text-primary-dark" : "text-muted hover:bg-slate-100 hover:text-ink"}`}
            >
              {icon}
              {label}
            </Link>
          );
        })}
      </nav>
      <div className={`${open ? "block" : "hidden"} border-t border-line p-4 md:block`}>
        <p className="truncate text-xs text-muted" title={email}>{email || "Signed in"}</p>
        <button className="mt-1 cursor-pointer text-sm font-medium text-primary hover:underline" onClick={() => supabase.auth.signOut().then(() => router.replace("/"))}>
          Sign out
        </button>
      </div>
    </aside>
  );
}
