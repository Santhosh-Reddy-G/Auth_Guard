"""Format immutable RunRecord artifacts as JSON, Markdown, HTML, or static demo data."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from authguard.models import Finding, RunRecord, Severity, Verdict
from authguard.redact import redact_text

_SEVERITY_ORDER = {
    Severity.critical: 0,
    Severity.high: 1,
    Severity.medium: 2,
    Severity.low: 3,
    None: 4,
}


def sorted_findings(findings: list[Finding], *, only_vulnerable: bool = False) -> list[Finding]:
    items = [f for f in findings if not only_vulnerable or f.verdict == Verdict.vulnerable]
    return sorted(
        items,
        key=lambda f: (
            0 if f.verdict == Verdict.vulnerable else 1 if f.verdict == Verdict.inconclusive else 2,
            _SEVERITY_ORDER.get(f.severity, 4),
            f.path_template,
        ),
    )


def render_json(run: RunRecord) -> str:
    return redact_text(run.model_dump_json(indent=2))


def render_markdown(run: RunRecord) -> str:
    card = run.scorecard
    lines = [
        f"# AuthGuard Report — `{run.target}` (`{run.id}`)",
        "",
        f"- **Base URL:** `{run.base_url}`",
        f"- **Status:** `{run.status}`",
        f"- **Started:** {run.started_at.isoformat()}",
    ]
    if run.finished_at:
        lines.append(f"- **Finished:** {run.finished_at.isoformat()}")
    if run.attestation:
        lines.append(
            f"- **Attestation:** {run.attestation.source} at {run.attestation.attested_at.isoformat()}"
        )
    lines.append("")

    if run.summary:
        lines.extend(["## Executive Summary", "", redact_text(run.summary), ""])

    if card:
        lines.extend(
            [
                "## Scorecard",
                "",
                "| Metric | Value |",
                "| --- | --- |",
                f"| Operations discovered | {card.operations_discovered} |",
                f"| Operations tested | {card.operations_tested} |",
                f"| Skipped (public) | {card.operations_skipped_public} |",
                f"| Requests sent | {card.requests_sent} |",
                f"| Duration | {card.duration_s:.2f}s |",
                f"| Vulnerable | {card.vulnerable} |",
                f"| Denied | {card.denied} |",
                f"| Inconclusive | {card.inconclusive} |",
                f"| Errors | {card.errors} |",
                "",
            ]
        )

    vuln = sorted_findings(run.findings, only_vulnerable=True)
    lines.append(f"## Confirmed Findings ({len(vuln)})")
    lines.append("")
    if not vuln:
        lines.append("No broken access-control vulnerabilities were confirmed in this run.")
        lines.append("")
    for f in vuln:
        sev = f.severity.value.upper() if f.severity else "INFO"
        leaked = ", ".join(f"`{k}={v}`" for k, v in f.leaked_fields.items()) or "none"
        lines.extend(
            [
                f"### [{sev}] {f.title}",
                "",
                f"- **Request:** `{f.request_line}`",
                f"- **Attacker:** `{f.as_persona}` -> **Owner:** `{f.owner_persona}` (`{f.object_id}`)",
                f"- **Status:** `HTTP {f.response_summary.status}`",
                f"- **Leaked fields:** {leaked}",
                "",
            ]
        )
        if f.writeup:
            lines.extend([f"**Explanation ({f.writeup_source}):** {redact_text(f.writeup)}", ""])
        if f.remediation:
            lines.extend([f"**Remediation:** {redact_text(f.remediation)}", ""])
        if f.repro_curl:
            lines.extend(["```bash", redact_text(f.repro_curl), "```", ""])

    return "\n".join(lines)


def render_html(run: RunRecord) -> str:
    card = run.scorecard
    vuln = sorted_findings(run.findings, only_vulnerable=True)
    rows_html = []
    for f in vuln:
        sev = (f.severity.value if f.severity else "info").upper()
        leaked = ", ".join(f"{html.escape(k)}={html.escape(v)}" for k, v in f.leaked_fields.items())
        rows_html.append(
            f"""
            <article class="finding">
              <div class="finding-head">
                <span class="badge badge-{html.escape(sev.lower())}">{html.escape(sev)}</span>
                <h3>{html.escape(f.title)}</h3>
              </div>
              <p class="meta"><code>{html.escape(f.request_line)}</code> · HTTP {f.response_summary.status} · Attacker <strong>{html.escape(f.as_persona)}</strong> vs Owner <strong>{html.escape(f.owner_persona)}</strong></p>
              <p><strong>Leaked fields:</strong> <code>{leaked or '—'}</code></p>
              <p>{html.escape(redact_text(f.writeup))}</p>
              <p><strong>Remediation:</strong> {html.escape(redact_text(f.remediation))}</p>
              <pre><code>{html.escape(redact_text(f.repro_curl))}</code></pre>
            </article>
            """
        )

    summary_html = html.escape(redact_text(run.summary)) if run.summary else ""
    stats_html = ""
    if card:
        stats_html = f"""
        <section class="stats">
          <div><span>Vulnerable</span><strong>{card.vulnerable}</strong></div>
          <div><span>Denied</span><strong>{card.denied}</strong></div>
          <div><span>Inconclusive</span><strong>{card.inconclusive}</strong></div>
          <div><span>Ops Tested</span><strong>{card.operations_tested}/{card.operations_discovered}</strong></div>
          <div><span>Requests</span><strong>{card.requests_sent}</strong></div>
          <div><span>Duration</span><strong>{card.duration_s:.2f}s</strong></div>
        </section>
        """

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AuthGuard Report — {html.escape(run.target)} ({html.escape(run.id)})</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #0b0f17; color: #e5e7eb; margin: 0; padding: 2rem; line-height: 1.5; }}
  main {{ max-width: 960px; margin: 0 auto; }}
  h1, h2, h3 {{ color: #f9fafb; }}
  .meta {{ color: #9ca3af; font-size: 0.9rem; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 0.75rem; margin: 1.5rem 0; }}
  .stats div {{ background: #111827; border: 1px solid #1f2937; border-radius: 0.5rem; padding: 0.75rem 1rem; }}
  .stats span {{ display: block; font-size: 0.75rem; color: #9ca3af; text-transform: uppercase; }}
  .stats strong {{ font-size: 1.4rem; color: #f9fafb; }}
  .finding {{ background: #111827; border: 1px solid #1f2937; border-radius: 0.75rem; padding: 1.25rem; margin-bottom: 1rem; }}
  .finding-head {{ display: flex; align-items: center; gap: 0.75rem; }}
  .badge {{ font-size: 0.7rem; font-weight: 700; padding: 0.2rem 0.5rem; border-radius: 999px; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #78350f; color: #fde68a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  pre {{ background: #030712; padding: 0.85rem; border-radius: 0.5rem; overflow-x: auto; border: 1px solid #1f2937; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }}
</style>
</head>
<body>
<main>
  <h1>AuthGuard Report — {html.escape(run.target)}</h1>
  <p class="meta">Run <code>{html.escape(run.id)}</code> · {html.escape(run.base_url)} · {html.escape(run.started_at.isoformat())}</p>
  <p>{summary_html}</p>
  {stats_html}
  <h2>Confirmed Findings ({len(vuln)})</h2>
  {"".join(rows_html) if rows_html else "<p>No broken access-control vulnerabilities confirmed.</p>"}
</main>
</body>
</html>
"""


def write_report(run: RunRecord, output_path: Path, fmt: str = "json") -> Path:
    fmt_norm = fmt.lower()
    if fmt_norm == "json":
        content = render_json(run)
    elif fmt_norm in {"md", "markdown"}:
        content = render_markdown(run)
    elif fmt_norm == "html":
        content = render_html(run)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    return output_path


def export_static_demo(
    runs: list[RunRecord],
    benchmark: dict[str, Any] | None,
    out_dir: Path,
) -> Path:
    """Export runs + scorecard as static JSON for read-only Vercel/Netlify dashboard deployment."""
    out_dir.mkdir(parents=True, exist_ok=True)
    runs_dir = out_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    summaries: list[dict[str, Any]] = []
    for run in runs:
        card = run.scorecard
        summaries.append(
            {
                "id": run.id,
                "target": run.target,
                "base_url": run.base_url,
                "status": run.status,
                "started_at": run.started_at.isoformat(),
                "finished_at": run.finished_at.isoformat() if run.finished_at else None,
                "operations_discovered": card.operations_discovered if card else 0,
                "operations_tested": card.operations_tested if card else 0,
                "requests_sent": card.requests_sent if card else 0,
                "duration_s": card.duration_s if card else 0.0,
                "vulnerable": card.vulnerable if card else 0,
                "denied": card.denied if card else 0,
                "inconclusive": card.inconclusive if card else 0,
                "errors": card.errors if card else 0,
                "findings_by_severity": card.findings_by_severity if card else {},
                "summary": redact_text(run.summary),
            }
        )
        (runs_dir / f"{run.id}.json").write_text(render_json(run), encoding="utf-8")

    (out_dir / "runs.json").write_text(
        json.dumps(summaries, indent=2, ensure_ascii=True),
        encoding="utf-8",
    )
    if benchmark is not None:
        (out_dir / "bench.json").write_text(
            json.dumps(benchmark, indent=2, ensure_ascii=True),
            encoding="utf-8",
        )
    return out_dir
