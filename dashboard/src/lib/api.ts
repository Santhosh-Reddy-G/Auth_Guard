export type Severity = "critical" | "high" | "medium" | "low";
export type Verdict = "vulnerable" | "denied" | "inconclusive" | "error";

export interface RunSummary {
  id: string;
  target: string;
  base_url: string;
  status: "queued" | "running" | "finished" | "failed";
  started_at: string;
  finished_at?: string | null;
  operations_discovered: number;
  operations_tested: number;
  requests_sent: number;
  duration_s: number;
  vulnerable: number;
  denied: number;
  inconclusive: number;
  errors: number;
  findings_by_severity: Record<string, number>;
  summary: string;
}

export interface ResponseSummary {
  status: number;
  duration_ms: number;
  shape: string;
  body: unknown;
  body_text: string;
  content_type: string;
  headers: Record<string, string>;
}

export interface Evidence {
  signal: string;
  detail: string;
}

export interface Finding {
  id: string;
  test_case_id: string;
  method: string;
  path_template: string;
  url_path: string;
  as_persona: string;
  owner_persona: string;
  object_id: string;
  verdict: Verdict;
  severity: Severity | null;
  title: string;
  request_line: string;
  response_summary: ResponseSummary;
  owner_summary?: ResponseSummary | null;
  leaked_fields: Record<string, string>;
  evidence: Evidence[];
  repro_curl: string;
  writeup: string;
  remediation: string;
  writeup_source: "agent" | "engine";
}

export interface Scorecard {
  target: string;
  operations_discovered: number;
  operations_tested: number;
  operations_skipped_public: number;
  requests_sent: number;
  duration_s: number;
  findings_by_severity: Record<string, number>;
  verdicts: Record<string, number>;
  vulnerable: number;
  denied: number;
  inconclusive: number;
  errors: number;
  known_bugs?: number | null;
  known_found?: number | null;
  false_positives?: number | null;
  recall?: number | null;
  precision?: number | null;
  budget_exhausted: boolean;
}

export interface RunRecord {
  id: string;
  target: string;
  base_url: string;
  status: "queued" | "running" | "finished" | "failed";
  started_at: string;
  finished_at?: string | null;
  attestation?: {
    statement: string;
    attested_at: string;
    source: string;
    target: string;
  } | null;
  config_snapshot: Record<string, unknown>;
  scorecard?: Scorecard | null;
  summary: string;
  summary_source: string;
  error?: string | null;
  plan: Array<Record<string, string>>;
  findings: Finding[];
}

export interface TargetInfo {
  name: string;
  base_url: string;
  owned: boolean;
  rate_limit_rps: number;
  request_budget: number;
  allow_state_changing: boolean;
  personas: string[];
}

export interface BenchmarkTargetRow {
  target: string;
  run_id: string;
  known_bugs: number;
  found: number;
  false_positives: number;
  recall: number;
  precision: number;
  operations_discovered: number;
  operations_tested: number;
  requests_sent: number;
  duration_s: number;
  missed: string[];
  fp_endpoints: string[];
}

export interface BenchmarkResult {
  id: string;
  generated_at: string | null;
  targets: BenchmarkTargetRow[];
}

export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
export const IS_DEMO_MODE = process.env.NEXT_PUBLIC_DEMO_MODE === "true";

function authHeaders(): HeadersInit {
  if (typeof window === "undefined") return {};
  const token = window.localStorage.getItem("authguard_token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export class UnauthorizedError extends Error {}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...authHeaders(),
      ...(init?.headers || {}),
    },
  });
  if (res.status === 401) {
    throw new UnauthorizedError("Dashboard authentication required");
  }
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export async function loginDashboard(password: string): Promise<void> {
  const data = await apiFetch<{ authenticated: boolean; token: string }>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ password }),
  });
  if (typeof window !== "undefined" && data.token) {
    window.localStorage.setItem("authguard_token", data.token);
  }
}

export async function logoutDashboard(): Promise<void> {
  if (typeof window !== "undefined") {
    window.localStorage.removeItem("authguard_token");
  }
  try {
    await apiFetch("/auth/logout", { method: "POST" });
  } catch {
    // ignore
  }
}

export async function fetchRuns(): Promise<{ runs: RunSummary[]; demo: boolean }> {
  if (!IS_DEMO_MODE) {
    try {
      const data = await apiFetch<{ runs: RunSummary[] }>("/scans");
      return { runs: data.runs, demo: false };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
    }
  }
  const demoRes = await fetch("/demo/runs.json");
  if (!demoRes.ok) return { runs: [], demo: true };
  const runs = (await demoRes.json()) as RunSummary[];
  return { runs, demo: true };
}

export async function fetchRun(id: string): Promise<{ run: RunRecord; demo: boolean }> {
  if (!IS_DEMO_MODE) {
    try {
      const run = await apiFetch<RunRecord>(`/scans/${id}`);
      return { run, demo: false };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
    }
  }
  const demoRes = await fetch(`/demo/runs/${id}.json`);
  if (!demoRes.ok) throw new Error(`Run ${id} not found`);
  const run = (await demoRes.json()) as RunRecord;
  return { run, demo: true };
}

export async function fetchFinding(
  runId: string,
  findingId: string
): Promise<{ finding: Finding; run: RunRecord; demo: boolean }> {
  const { run, demo } = await fetchRun(runId);
  const finding = run.findings.find((f) => f.id === findingId);
  if (!finding) {
    throw new Error(`Finding ${findingId} not found`);
  }
  return { finding, run, demo };
}

export async function fetchBenchmark(): Promise<BenchmarkResult> {
  if (!IS_DEMO_MODE) {
    try {
      return await apiFetch<BenchmarkResult>("/bench");
    } catch {
      // fall back to static demo
    }
  }
  const demoRes = await fetch("/demo/bench.json");
  if (!demoRes.ok) return { id: "none", generated_at: null, targets: [] };
  return (await demoRes.json()) as BenchmarkResult;
}

export async function fetchTargets(): Promise<{
  attestation_statement: string;
  targets: TargetInfo[];
}> {
  return apiFetch("/targets");
}

export async function previewScanPlan(target: string, stateChanging: boolean) {
  return apiFetch<{
    target: string;
    base_url: string;
    state_changing: boolean;
    rate_limit_rps: number;
    request_budget: number;
    statement: string;
    operations: Array<{ method: string; path: string; host: string; identifiers: string }>;
  }>("/scans/preview", {
    method: "POST",
    body: JSON.stringify({ target, state_changing: stateChanging }),
  });
}

export async function startScan(payload: {
  target: string;
  attestation_confirmed: boolean;
  state_changing: boolean;
  confirm_scope: boolean;
  use_agent: boolean;
}): Promise<{ run_id: string; status: string }> {
  return apiFetch("/scans", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
