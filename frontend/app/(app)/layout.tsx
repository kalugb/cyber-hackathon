import { Suspense } from "react";
import Sidebar from "@/components/Sidebar";

export default function AppLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen md:grid md:grid-cols-[17.5rem_1fr]">
      <Suspense><Sidebar /></Suspense>
      <div className="min-w-0">{children}</div>
    </div>
  );
}
