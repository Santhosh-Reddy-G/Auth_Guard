"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Plus, ArrowRight, ShieldCheck, Activity } from "lucide-react";
import { fetchRuns, UnauthorizedError, type RunSummary } from "@/lib/api";
import { Navbar } from "@/components/Navbar";
import { NewScanModal } from "@/components/NewScanModal";

export default function RunsListPage() {
  const router = useRouter();
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [demo, setDemo] = useState(false);
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);

  useEffect(() => {
    fetchRuns()
      .then((res) => {
        setRuns(res.runs);
        setDemo(res.demo);
      })
      .catch((err) => {
        if (err instanceof UnauthorizedError) {
          router.push("/login");
        }
      })
      .finally(() => setLoading(false));
  }, [router]);

  return (
    <div className="min-h-screen">
      <Navbar demo={demo} />
      <main className="mx-auto max-w-6xl px-6 py-10">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-white">Scan Runs</h1>
            <p className="mt-1 text-sm text-slate-400">
              Immutable BOLA/IDOR verification runs against allowlisted applications.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <Link
              href="/bench"
              className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm font-medium text-slate-200 transition hover:bg-slate-800"
            >
              Benchmark Scorecard
            </Link>
            {!demo && (
              <button
                onClick={() => setModalOpen(true)}
                className="flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400"
              >
                <Plus className="h-4 w-4" />
                New Scan
              </button>
            )}
          </div>
        </div>

        <div className="mt-8 overflow-hidden rounded-xl border border-slate-800 bg-[#0f1623]">
          {loading ? (
            <div className="p-10 text-center text-sm text-slate-400">Loading scan history...</div>
          ) : runs.length === 0 ? (
            <div className="p-12 text-center">
              <ShieldCheck className="mx-auto h-10 w-10 text-slate-600" />
              <h2 className="mt-3 text-base font-medium text-slate-200">No scans recorded yet</h2>
              <p className="mt-1 text-sm text-slate-400">
                Run <code className="rounded bg-slate-800 px-1.5 py-0.5 text-emerald-300">authguard bench --export-demo</code> or start a live scan.
              </p>
            </div>
          ) : (
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-900/60 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3.5">Target</th>
                  <th className="px-5 py-3.5">Run ID</th>
                  <th className="px-5 py-3.5">Status</th>
                  <th className="px-5 py-3.5">Severity Mix</th>
                  <th className="px-5 py-3.5 text-right">Ops Tested</th>
                  <th className="px-5 py-3.5 text-right">Duration</th>
                  <th className="px-5 py-3.5"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {runs.map((run) => {
                  const sev = run.findings_by_severity || {};
                  return (
                    <tr key={run.id} className="transition hover:bg-slate-800/30">
                      <td className="px-5 py-4">
                        <div className="font-medium text-white">{run.target}</div>
                        <div className="font-mono text-xs text-slate-500">{run.base_url}</div>
                      </td>
                      <td className="px-5 py-4 font-mono text-xs text-slate-300">{run.id}</td>
                      <td className="px-5 py-4">
                        {run.status === "running" ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/40 bg-sky-500/10 px-2.5 py-0.5 text-xs text-sky-300">
                            <Activity className="h-3 w-3 animate-pulse" />
                            running
                          </span>
                        ) : run.status === "finished" ? (
                          <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs text-emerald-300">
                            finished
                          </span>
                        ) : (
                          <span className="inline-flex items-center rounded-full border border-rose-500/30 bg-rose-500/10 px-2.5 py-0.5 text-xs text-rose-300">
                            {run.status}
                          </span>
                        )}
                      </td>
                      <td className="px-5 py-4">
                        <div className="flex flex-wrap gap-1.5 text-xs">
                          {sev.critical ? (
                            <span className="rounded-full bg-rose-950 px-2 py-0.5 font-semibold text-rose-200 ring-1 ring-rose-700/60">
                              {sev.critical} critical
                            </span>
                          ) : null}
                          {sev.high ? (
                            <span className="rounded-full bg-orange-950 px-2 py-0.5 font-semibold text-orange-200 ring-1 ring-orange-700/60">
                              {sev.high} high
                            </span>
                          ) : null}
                          {sev.medium ? (
                            <span className="rounded-full bg-amber-950 px-2 py-0.5 font-semibold text-amber-200 ring-1 ring-amber-700/60">
                              {sev.medium} medium
                            </span>
                          ) : null}
                          {!sev.critical && !sev.high && !sev.medium && !sev.low && (
                            <span className="text-slate-500">{run.vulnerable} vulnerable</span>
                          )}
                        </div>
                      </td>
                      <td className="px-5 py-4 text-right font-mono text-xs text-slate-300">
                        {run.operations_tested}/{run.operations_discovered}
                      </td>
                      <td className="px-5 py-4 text-right font-mono text-xs text-slate-300">
                        {run.duration_s.toFixed(2)}s
                      </td>
                      <td className="px-5 py-4 text-right">
                        <Link
                          href={`/runs/${run.id}`}
                          className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                        >
                          Inspect <ArrowRight className="h-3.5 w-3.5" />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </main>

      <NewScanModal open={modalOpen} onClose={() => setModalOpen(false)} />
    </div>
  );
}
