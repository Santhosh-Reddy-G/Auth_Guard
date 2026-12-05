"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ShieldAlert, BarChart3, ListChecks, LogOut } from "lucide-react";
import { IS_DEMO_MODE, logoutDashboard } from "@/lib/api";

export function Navbar({ demo = false }: { demo?: boolean }) {
  const pathname = usePathname();
  const router = useRouter();

  async function handleLogout() {
    await logoutDashboard();
    router.push("/login");
  }

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090d14]/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3.5">
        <div className="flex items-center gap-6">
          <Link href="/" className="flex items-center gap-2.5 font-semibold tracking-tight text-slate-100">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <ShieldAlert className="h-4 w-4" />
            </span>
            <span>AuthGuard</span>
          </Link>
          <nav className="flex items-center gap-1 text-sm">
            <Link
              href="/"
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 transition ${
                pathname === "/" || pathname.startsWith("/runs")
                  ? "bg-slate-800/90 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ListChecks className="h-4 w-4" />
              Scans
            </Link>
            <Link
              href="/bench"
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 transition ${
                pathname === "/bench"
                  ? "bg-slate-800/90 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <BarChart3 className="h-4 w-4" />
              Scorecard
            </Link>
          </nav>
        </div>

        <div className="flex items-center gap-3">
          {(demo || IS_DEMO_MODE) && (
            <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
              Static Demo Mode
            </span>
          )}
          {!demo && !IS_DEMO_MODE && pathname !== "/login" && (
            <button
              onClick={handleLogout}
              className="flex items-center gap-1.5 rounded-md border border-slate-800 px-2.5 py-1.5 text-xs text-slate-400 transition hover:border-slate-700 hover:text-slate-200"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
