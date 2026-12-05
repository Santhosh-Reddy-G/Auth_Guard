"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Award, CheckCircle2, ArrowRight } from "lucide-react";
import { fetchBenchmark, type BenchmarkResult } from "@/lib/api";
import { Navbar } from "@/components/Navbar";

export default function BenchmarkPage() {
  const [bench, setBench] = useState<BenchmarkResult | null>(null);

  useEffect(() => {
    fetchBenchmark().then(setBench);
  }, []);

  return (
    <div className="min-h-screen">
      <Navbar />
      <main className="mx-auto max-w-6xl px-6 py-10">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
              <Award className="h-3.5 w-3.5" />
              Verified Benchmark Scorecard
            </div>
            <h1 className="mt-3 text-2xl font-semibold tracking-tight text-white">
              Access-Control Detection Metrics
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Measured recall, precision, and false positives against intentionally vulnerable local lab targets.
            </p>
          </div>
          {bench?.generated_at && (
            <div className="font-mono text-xs text-slate-500">
              Generated {new Date(bench.generated_at).toLocaleString()}
            </div>
          )}
        </div>

        <div className="mt-8 overflow-hidden rounded-xl border border-slate-800 bg-[#0f1623]">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900/60 text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-5 py-3.5">Target</th>
                <th className="px-5 py-3.5 text-right">Known AC Bugs</th>
                <th className="px-5 py-3.5 text-right">Found</th>
                <th className="px-5 py-3.5 text-right">False Positives</th>
                <th className="px-5 py-3.5 text-right">Recall</th>
                <th className="px-5 py-3.5 text-right">Precision</th>
                <th className="px-5 py-3.5 text-right">Ops Tested</th>
                <th className="px-5 py-3.5 text-right">Time</th>
                <th className="px-5 py-3.5"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(bench?.targets || []).map((row) => (
                <tr key={row.target} className="transition hover:bg-slate-800/30">
                  <td className="px-5 py-4 font-semibold text-white">{row.target}</td>
                  <td className="px-5 py-4 text-right font-mono text-slate-300">{row.known_bugs}</td>
                  <td className="px-5 py-4 text-right font-mono font-semibold text-emerald-400">{row.found}</td>
                  <td className="px-5 py-4 text-right font-mono text-amber-300">{row.false_positives}</td>
                  <td className="px-5 py-4 text-right font-mono text-white">{(row.recall * 100).toFixed(0)}%</td>
                  <td className="px-5 py-4 text-right font-mono text-white">{(row.precision * 100).toFixed(0)}%</td>
                  <td className="px-5 py-4 text-right font-mono text-slate-300">
                    {row.operations_tested}/{row.operations_discovered}
                  </td>
                  <td className="px-5 py-4 text-right font-mono text-slate-300">{row.duration_s.toFixed(2)}s</td>
                  <td className="px-5 py-4 text-right">
                    {row.run_id && (
                      <Link
                        href={`/runs/${row.run_id}`}
                        className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                      >
                        View Run <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                    )}
                  </td>
                </tr>
              ))}
              {(!bench || bench.targets.length === 0) && (
                <tr>
                  <td colSpan={9} className="px-5 py-10 text-center text-sm text-slate-500">
                    No benchmark results yet. Run <code className="text-emerald-300">authguard bench --export-demo</code>.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="mt-6 flex items-center gap-2 text-xs text-slate-400">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <span>
            Metrics are computed directly by comparing oracle findings against ground-truth fixtures in{" "}
            <code className="text-slate-300">bench/expected/</code>.
          </span>
        </div>
      </main>
    </div>
  );
}
