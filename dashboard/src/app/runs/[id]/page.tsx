"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, ArrowUpDown, Activity, CheckCircle2, AlertTriangle, Sparkles } from "lucide-react";
import {
  API_BASE,
  fetchRun,
  UnauthorizedError,
  type Finding,
  type RunRecord,
  type Verdict,
} from "@/lib/api";
import { Navbar } from "@/components/Navbar";
import { MethodBadge, SeverityBadge, VerdictBadge } from "@/components/Badges";

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export default function RunDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const [run, setRun] = useState<RunRecord | null>(null);
  const [demo, setDemo] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<"all" | Verdict>("all");
  const [sortBy, setSortBy] = useState<"severity" | "verdict" | "path">("severity");
  const [liveProgress, setLiveProgress] = useState<{ done: number; total: number; phase?: string; message?: string }>({
    done: 0,
    total: 0,
  });
  const [liveFindings, setLiveFindings] = useState<Finding[]>([]);

  useEffect(() => {
    let active = true;
    fetchRun(params.id)
      .then((res) => {
        if (!active) return;
        setRun(res.run);
        setDemo(res.demo);
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof UnauthorizedError) router.push("/login");
        else setError(err instanceof Error ? err.message : "Failed to load run");
      });
    return () => {
      active = false;
    };
  }, [params.id, router]);

  useEffect(() => {
    if (!run || run.status !== "running" || demo) return;
    const source = new EventSource(`${API_BASE}/scans/${run.id}/stream`, { withCredentials: true });
    source.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.type === "phase") {
          setLiveProgress((p) => ({ ...p, phase: data.phase, message: data.message }));
        } else if (data.type === "progress") {
          setLiveProgress((p) => ({ ...p, done: data.done, total: data.total }));
        } else if (data.type === "finding" && data.finding) {
          setLiveFindings((prev) => [...prev, data.finding as Finding]);
        } else if (data.type === "finished" || data.type === "failed") {
          source.close();
          fetchRun(run.id).then((res) => setRun(res.run));
        }
      } catch {
        // ignore malformed keepalive
      }
    };
    return () => source.close();
  }, [run, demo]);

  const findings = useMemo(() => {
    const base = run?.findings && run.findings.length > 0 ? run.findings : liveFindings;
    const filtered = filter === "all" ? base : base.filter((f) => f.verdict === filter);
    return [...filtered].sort((a, b) => {
      if (sortBy === "severity") {
        const va = a.verdict === "vulnerable" ? 0 : 1;
        const vb = b.verdict === "vulnerable" ? 0 : 1;
        if (va !== vb) return va - vb;
        const sa = a.severity ? SEV_RANK[a.severity] ?? 9 : 9;
        const sb = b.severity ? SEV_RANK[b.severity] ?? 9 : 9;
        return sa - sb;
      }
      if (sortBy === "verdict") return a.verdict.localeCompare(b.verdict);
      return a.path_template.localeCompare(b.path_template);
    });
  }, [run, liveFindings, filter, sortBy]);

  const card = run?.scorecard;
  const pct = liveProgress.total > 0 ? Math.round((liveProgress.done / liveProgress.total) * 100) : 0;

  return (
    <div className="min-h-screen">
      <Navbar demo={demo} />
      <main className="mx-auto max-w-6xl px-6 py-8">
        <Link href="/" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-white">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to runs
        </Link>

        {error && (
          <div className="mt-6 rounded-xl border border-rose-500/40 bg-rose-950/50 p-4 text-sm text-rose-200">
            {error}
          </div>
        )}

        {run && (
          <>
            <div className="mt-4 flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-3">
                  <h1 className="text-2xl font-semibold tracking-tight text-white">{run.target}</h1>
                  <span className="rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-xs text-slate-300">
                    {run.id}
                  </span>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-400">{run.base_url}</p>
              </div>
              {run.attestation && (
                <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 px-3 py-1.5 text-xs text-emerald-300">
                  <CheckCircle2 className="h-4 w-4" />
                  Ownership attested ({run.attestation.source})
                </div>
              )}
            </div>

            {run.status === "running" && (
              <div className="mt-6 rounded-xl border border-sky-500/30 bg-sky-950/20 p-5">
                <div className="flex items-center justify-between text-sm">
                  <div className="flex items-center gap-2 font-medium text-sky-200">
                    <Activity className="h-4 w-4 animate-pulse text-sky-400" />
                    <span>{liveProgress.phase ? `Phase: ${liveProgress.phase}` : "Running scan..."}</span>
                    {liveProgress.message && <span className="text-xs text-slate-400">— {liveProgress.message}</span>}
                  </div>
                  <span className="font-mono text-xs text-sky-300">
                    {liveProgress.done}/{liveProgress.total} ({pct}%)
                  </span>
                </div>
                <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full bg-sky-400 transition-all duration-300"
                    style={{ width: `${Math.max(pct, 5)}%` }}
                  />
                </div>
              </div>
            )}

            {run.status === "failed" && (
              <div className="mt-6 flex items-center gap-3 rounded-xl border border-rose-500/40 bg-rose-950/40 p-4 text-sm text-rose-200">
                <AlertTriangle className="h-5 w-5 shrink-0 text-rose-400" />
                <span>{run.error || "Scan failed."}</span>
              </div>
            )}

            {card && (
              <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                <StatCard label="Vulnerable" value={card.vulnerable} accent="text-rose-400" />
                <StatCard label="Denied" value={card.denied} accent="text-emerald-400" />
                <StatCard label="Inconclusive" value={card.inconclusive} accent="text-amber-300" />
                <StatCard label="Ops Tested" value={`${card.operations_tested}/${card.operations_discovered}`} />
                <StatCard label="Requests" value={card.requests_sent} />
                <StatCard label="Duration" value={`${card.duration_s.toFixed(2)}s`} />
              </div>
            )}

            {run.summary && (
              <div className="mt-6 rounded-xl border border-slate-800 bg-[#0f1623] p-5">
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
                  Triage Summary ({run.summary_source || "engine"})
                </div>
                <p className="mt-2 text-sm leading-relaxed text-slate-200">{run.summary}</p>
              </div>
            )}

            <div className="mt-8 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0f1623] p-1 text-xs">
                {(["all", "vulnerable", "inconclusive", "denied"] as const).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setFilter(tab)}
                    className={`rounded-md px-3 py-1.5 font-medium capitalize transition ${
                      filter === tab ? "bg-slate-800 text-white" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>

              <button
                onClick={() =>
                  setSortBy((s) => (s === "severity" ? "verdict" : s === "verdict" ? "path" : "severity"))
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0f1623] px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                <ArrowUpDown className="h-3.5 w-3.5" />
                Sort: <span className="font-medium capitalize text-white">{sortBy}</span>
              </button>
            </div>

            <div className="mt-4 overflow-hidden rounded-xl border border-slate-800 bg-[#0f1623]">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-900/60 text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Verdict</th>
                    <th className="px-4 py-3">Endpoint</th>
                    <th className="px-4 py-3">Actor → Owner</th>
                    <th className="px-4 py-3 text-right">Status</th>
                    <th className="px-4 py-3"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {findings.map((f) => (
                    <tr key={f.id} className="transition hover:bg-slate-800/30">
                      <td className="px-4 py-3.5">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="px-4 py-3.5">
                        <VerdictBadge verdict={f.verdict} />
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-2">
                          <MethodBadge method={f.method} />
                          <span className="font-mono text-xs text-slate-200">{f.url_path}</span>
                        </div>
                        <div className="mt-0.5 text-xs text-slate-400">{f.title}</div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-300">
                        {f.as_persona} → {f.owner_persona}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-300">
                        {f.response_summary.status}
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <Link
                          href={`/runs/${run.id}/findings/${f.id}`}
                          className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
                        >
                          Inspect responses →
                        </Link>
                      </td>
                    </tr>
                  ))}
                  {findings.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                        No findings match this filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </main>
    </div>
  );
}

function StatCard({ label, value, accent }: { label: string; value: string | number; accent?: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0f1623] p-4">
      <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">{label}</div>
      <div className={`mt-1 font-mono text-xl font-semibold ${accent || "text-white"}`}>{value}</div>
    </div>
  );
}
