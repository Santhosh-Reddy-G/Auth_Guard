"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { ShieldCheck, X, Play, AlertTriangle } from "lucide-react";
import { fetchTargets, previewScanPlan, startScan, type TargetInfo } from "@/lib/api";

export function NewScanModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const [targets, setTargets] = useState<TargetInfo[]>([]);
  const [statement, setStatement] = useState("");
  const [selected, setSelected] = useState("");
  const [attested, setAttested] = useState(false);
  const [stateChanging, setStateChanging] = useState(false);
  const [confirmScope, setConfirmScope] = useState(false);
  const [useAgent, setUseAgent] = useState(true);
  const [plan, setPlan] = useState<Awaited<ReturnType<typeof previewScanPlan>> | null>(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    fetchTargets()
      .then((data) => {
        setTargets(data.targets);
        setStatement(data.attestation_statement);
        if (data.targets.length > 0 && !selected) {
          setSelected(data.targets[0].name);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load allowlisted targets"));
  }, [open, selected]);

  async function handlePreview() {
    if (!selected) return;
    setLoadingPlan(true);
    setError("");
    try {
      const p = await previewScanPlan(selected, stateChanging);
      setPlan(p);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to preview plan");
    } finally {
      setLoadingPlan(false);
    }
  }

  async function handleStart() {
    if (!selected || !attested) return;
    if (stateChanging && !confirmScope) return;
    setSubmitting(true);
    setError("");
    try {
      const res = await startScan({
        target: selected,
        attestation_confirmed: attested,
        state_changing: stateChanging,
        confirm_scope: confirmScope,
        use_agent: useAgent,
      });
      onClose();
      router.push(`/runs/${res.run_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setSubmitting(false);
    }
  }

  if (!open) return null;
  const activeTarget = targets.find((t) => t.name === selected);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl rounded-xl border border-slate-800 bg-[#0f1623] p-6 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-emerald-400" />
            <h2 className="text-lg font-semibold text-white">Start Authorized Scan</h2>
          </div>
          <button onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-4 space-y-4">
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Allowlisted Target (targets.yaml)
            </label>
            <select
              value={selected}
              onChange={(e) => {
                setSelected(e.target.value);
                setPlan(null);
              }}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
            >
              {targets.map((t) => (
                <option key={t.name} value={t.name}>
                  {t.name} — {t.base_url} ({t.rate_limit_rps} rps, budget {t.request_budget})
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                checked={stateChanging}
                disabled={!activeTarget?.allow_state_changing}
                onChange={(e) => {
                  setStateChanging(e.target.checked);
                  setConfirmScope(false);
                  setPlan(null);
                }}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-emerald-500"
              />
              Enable state-changing probes (setup-created objects only)
            </label>

            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                checked={useAgent}
                onChange={(e) => setUseAgent(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-emerald-500"
              />
              LLM write-ups (if configured)
            </label>
          </div>

          <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3.5">
            <label className="flex items-start gap-2.5 text-sm text-amber-100">
              <input
                type="checkbox"
                checked={attested}
                onChange={(e) => setAttested(e.target.checked)}
                className="mt-1 h-4 w-4 rounded border-amber-500/60 bg-slate-900 text-emerald-500"
              />
              <span>
                <strong className="block text-amber-300">Ownership Attestation (required)</strong>
                <span className="text-xs text-slate-300">{statement}</span>
              </span>
            </label>
          </div>

          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={handlePreview}
              disabled={!selected || loadingPlan}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              {loadingPlan ? "Mapping endpoints..." : "Preview Scan Plan"}
            </button>
            <span className="text-xs text-slate-500">DELETE is never sent</span>
          </div>

          {plan && (
            <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs">
              <div className="mb-2 text-slate-400">{plan.statement}</div>
              {plan.operations.map((op, i) => (
                <div key={i} className="flex items-center justify-between py-0.5 text-slate-300">
                  <span>
                    <span className="text-sky-400">{op.method}</span> {op.path}
                  </span>
                  <span className="text-slate-500">{op.identifiers}</span>
                </div>
              ))}
            </div>
          )}

          {stateChanging && (
            <label className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
              <input
                type="checkbox"
                checked={confirmScope}
                onChange={(e) => setConfirmScope(e.target.checked)}
                className="h-4 w-4 rounded border-rose-500 bg-slate-900"
              />
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              I confirm the scan plan above for state-changing probes on setup-created objects.
            </label>
          )}

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 p-3 text-xs text-rose-200">
              {error}
            </div>
          )}
        </div>

        <div className="mt-6 flex justify-end gap-3 border-t border-slate-800 pt-4">
          <button
            onClick={onClose}
            className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            onClick={handleStart}
            disabled={!attested || (stateChanging && !confirmScope) || submitting}
            className="flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Play className="h-4 w-4" />
            {submitting ? "Starting..." : "Run Scan"}
          </button>
        </div>
      </div>
    </div>
  );
}
