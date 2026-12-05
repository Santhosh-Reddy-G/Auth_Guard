import type { Severity, Verdict } from "@/lib/api";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-rose-950/80 text-rose-200 border-rose-700/60",
  high: "bg-orange-950/80 text-orange-200 border-orange-700/60",
  medium: "bg-amber-950/80 text-amber-200 border-amber-700/60",
  low: "bg-sky-950/80 text-sky-200 border-sky-700/60",
};

const VERDICT_STYLES: Record<string, string> = {
  vulnerable: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  denied: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  inconclusive: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  error: "bg-slate-700/40 text-slate-300 border-slate-600/50",
};

export function SeverityBadge({ severity }: { severity: Severity | null | undefined }) {
  if (!severity) return <span className="text-xs text-slate-500">—</span>;
  const cls = SEVERITY_STYLES[severity] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${cls}`}>
      {severity}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const cls = VERDICT_STYLES[verdict] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${cls}`}>
      {verdict}
    </span>
  );
}

export function MethodBadge({ method }: { method: string }) {
  const m = method.toUpperCase();
  const color =
    m === "GET"
      ? "text-sky-300 bg-sky-950/60 border-sky-800/60"
      : m === "PATCH" || m === "PUT" || m === "POST"
      ? "text-amber-300 bg-amber-950/60 border-amber-800/60"
      : "text-slate-300 bg-slate-800 border-slate-700";
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${color}`}>
      {m}
    </span>
  );
}
