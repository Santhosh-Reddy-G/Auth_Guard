"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, Copy, Check, ShieldAlert, Wrench } from "lucide-react";
import { fetchFinding, UnauthorizedError, type Finding, type RunRecord } from "@/lib/api";
import { Navbar } from "@/components/Navbar";
import { MethodBadge, SeverityBadge, VerdictBadge } from "@/components/Badges";

export default function FindingDetailPage() {
  const params = useParams<{ id: string; fid: string }>();
  const router = useRouter();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [run, setRun] = useState<RunRecord | null>(null);
  const [demo, setDemo] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    fetchFinding(params.id, params.fid)
      .then((res) => {
        setFinding(res.finding);
        setRun(res.run);
        setDemo(res.demo);
      })
      .catch((err) => {
        if (err instanceof UnauthorizedError) router.push("/login");
        else setError(err instanceof Error ? err.message : "Failed to load finding");
      });
  }, [params.id, params.fid, router]);

  function copyCurl() {
    if (!finding?.repro_curl) return;
    navigator.clipboard.writeText(finding.repro_curl);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="min-h-screen">
      <Navbar demo={demo} />
      <main className="mx-auto max-w-6xl px-6 py-8">
        <Link href={`/runs/${params.id}`} className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-white">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to run {run?.target || params.id}
        </Link>

        {error && (
          <div className="mt-6 rounded-xl border border-rose-500/40 bg-rose-950/50 p-4 text-sm text-rose-200">
            {error}
          </div>
        )}

        {finding && (
          <>
            <div className="mt-4 rounded-xl border border-slate-800 bg-[#0f1623] p-6">
              <div className="flex flex-wrap items-center gap-2.5">
                <SeverityBadge severity={finding.severity} />
                <VerdictBadge verdict={finding.verdict} />
                <MethodBadge method={finding.method} />
                <code className="font-mono text-sm text-slate-200">{finding.url_path}</code>
              </div>
              <h1 className="mt-3 text-xl font-semibold text-white">{finding.title}</h1>
              <p className="mt-1 font-mono text-xs text-slate-400">
                Attacker: <span className="text-rose-300">{finding.as_persona}</span> · Owner:{" "}
                <span className="text-emerald-300">{finding.owner_persona}</span> · Object:{" "}
                <span className="text-slate-200">{finding.object_id}</span>
              </p>

              {Object.keys(finding.leaked_fields).length > 0 && (
                <div className="mt-4 flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium uppercase tracking-wider text-rose-300">
                    Leaked Identifying Fields:
                  </span>
                  {Object.entries(finding.leaked_fields).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-xs text-rose-200"
                    >
                      {k} = {v}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {/* Side-by-side Alice vs Bob diff */}
            <div className="mt-6 grid gap-4 lg:grid-cols-2">
              <ResponsePanel
                title={`Owner Baseline (${finding.owner_persona})`}
                subtitle="What the legitimate owner received"
                status={finding.owner_summary?.status ?? 200}
                body={finding.owner_summary?.body}
                highlightValues={new Set(Object.values(finding.leaked_fields))}
                tone="emerald"
              />
              <ResponsePanel
                title={`Cross-Test Response (${finding.as_persona})`}
                subtitle={`What ${finding.as_persona} received when requesting ${finding.owner_persona}'s object`}
                status={finding.response_summary.status}
                body={finding.response_summary.body}
                highlightValues={new Set(Object.values(finding.leaked_fields))}
                tone={finding.verdict === "vulnerable" ? "rose" : "slate"}
              />
            </div>

            {finding.repro_curl && (
              <div className="mt-6 rounded-xl border border-slate-800 bg-[#0f1623] p-5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Reproduce Live (curl)
                  </span>
                  <button
                    onClick={copyCurl}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? "Copied" : "Copy curl"}
                  </button>
                </div>
                <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs text-emerald-300">
                  {finding.repro_curl}
                </pre>
              </div>
            )}

            <div className="mt-6 grid gap-4 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-[#0f1623] p-5">
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                  Explanation ({finding.writeup_source})
                </div>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-200">
                  {finding.writeup || "No writeup generated for this verdict."}
                </p>
                {finding.remediation && (
                  <div className="mt-4 border-t border-slate-800 pt-4">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      <Wrench className="h-3.5 w-3.5 text-emerald-400" />
                      Remediation
                    </div>
                    <p className="mt-2 text-sm leading-relaxed text-slate-300">{finding.remediation}</p>
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0f1623] p-5">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Oracle Evidence Ladder
                </div>
                <ul className="mt-3 space-y-2.5">
                  {finding.evidence.map((ev, idx) => (
                    <li key={idx} className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs">
                      <span className="font-mono font-semibold text-sky-300">{ev.signal}</span>
                      <p className="mt-1 text-slate-300">{ev.detail}</p>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </>
        )}
      </main>
    </div>
  );
}

function ResponsePanel({
  title,
  subtitle,
  status,
  body,
  highlightValues,
  tone,
}: {
  title: string;
  subtitle: string;
  status: number;
  body: unknown;
  highlightValues: Set<string>;
  tone: "emerald" | "rose" | "slate";
}) {
  const border =
    tone === "emerald"
      ? "border-emerald-500/30"
      : tone === "rose"
      ? "border-rose-500/40"
      : "border-slate-800";

  const formatted = JSON.stringify(body ?? {}, null, 2);
  const lines = formatted.split("\n");

  return (
    <div className={`rounded-xl border ${border} bg-[#0f1623] p-5`}>
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-white">{title}</h2>
          <p className="text-xs text-slate-400">{subtitle}</p>
        </div>
        <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-slate-200">
          HTTP {status}
        </span>
      </div>
      <pre className="mt-3 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs leading-relaxed">
        {lines.map((line, i) => {
          const hit = Array.from(highlightValues).some((v) => v && line.includes(v));
          return (
            <div
              key={i}
              className={hit ? "rounded bg-rose-500/20 px-1 text-rose-200 ring-1 ring-rose-500/30" : "text-slate-300"}
            >
              {line}
            </div>
          );
        })}
      </pre>
    </div>
  );
}
