"use client";
import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";

const items = [
  { href: "/dashboard", label: "Scan", match: ["/dashboard"] },
  { href: "/history", label: "Scan history", match: ["/history", "/scans"] },
  { href: "/rules", label: "Organisation rules", match: ["/rules"] },
  { href: "/settings", label: "Settings", match: ["/settings"] },
];

export default function Sidebar() {
  const path = usePathname();
  const [open, setOpen] = useState(false);

  return (
    <aside className="border-b bg-white md:border-r md:border-b-0">
      <div className="flex items-center justify-between p-4">
        <span className="font-bold">Compliance Scanner</span>
        <button
          className="rounded border px-3 py-1 text-sm md:hidden"
          aria-expanded={open}
          aria-controls="sidebar-nav"
          onClick={() => setOpen(!open)}
        >
          Menu
        </button>
      </div>
      <nav id="sidebar-nav" aria-label="Main" className={`${open ? "block" : "hidden"} px-2 pb-4 md:block`}>
        {items.map(({ href, label, match }) => {
          const active = match.some((m) => path === m || path.startsWith(`${m}/`));
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              onClick={() => setOpen(false)}
              className={`block rounded-lg px-3 py-2 text-sm ${active ? "bg-slate-900 font-medium text-white" : "text-slate-700 hover:bg-slate-100"}`}
            >
              {label}
            </Link>
          );
        })}
      </nav>
    </aside>
  );
}
