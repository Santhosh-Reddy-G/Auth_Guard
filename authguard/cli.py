"""AuthGuard CLI: scan, report, bench, export-demo."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from authguard.config import ConfigError, load_targets, public_snapshot
from authguard.engine.pipeline import preview_plan, run_scan
from authguard.models import ATTESTATION_STATEMENT, Attestation, Verdict, utcnow
from authguard.report.export import export_static_demo, render_markdown, write_report
from authguard.safety import PolicyError
from authguard.store.db import get_latest_benchmark, get_run, list_runs, save_benchmark, save_run

app = typer.Typer(
    name="authguard",
    help="Access-control testing for web APIs you own.",
    no_args_is_help=True,
)
console = Console()


def _load_target_or_exit(target_name: str, targets_file: Optional[Path]):
    try:
        _, targets = load_targets(targets_file)
    except ConfigError as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    if target_name not in targets:
        allowed = ", ".join(sorted(targets)) or "(none)"
        console.print(
            f"[red]Refused:[/red] '{target_name}' is not in targets.yaml. "
            f"Allowed targets: {allowed}. There is no bypass flag."
        )
        raise typer.Exit(code=2)
    return targets[target_name]


def _print_plan(plan: dict) -> None:
    table = Table(title=f"Scan Plan — {plan['target']} ({plan['base_url']})")
    table.add_column("Method", style="cyan", no_wrap=True)
    table.add_column("Path", style="white")
    table.add_column("Identifiers", style="yellow")
    for row in plan["operations"][:40]:
        table.add_row(row["method"], row["path"], row["identifiers"])
    if len(plan["operations"]) > 40:
        table.add_row("...", f"({len(plan['operations']) - 40} more operations)", "")
    console.print(table)
    console.print(f"[dim]{plan['statement']}[/dim]")
    console.print(
        f"[dim]Rate limit: {plan['rate_limit_rps']} rps | Budget: {plan['request_budget']} requests[/dim]"
    )


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target name from targets.yaml"),
    state_changing: bool = typer.Option(
        False, "--state-changing", help="Opt in to state-changing probes on setup-created objects only."
    ),
    confirm_scope: bool = typer.Option(
        False, "--confirm-scope", help="Non-interactive confirmation of printed scan plan."
    ),
    attest: bool = typer.Option(
        False, "--attest", help="Confirm ownership attestation non-interactively for CI/scripts."
    ),
    no_agent: bool = typer.Option(False, "--no-agent", help="Disable LLM-assisted classification and writeups."),
    spec: Optional[str] = typer.Option(None, "--spec", help="Override OpenAPI spec URL or file path."),
    har: Optional[str] = typer.Option(None, "--har", help="Override HAR file path."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write report to file."),
    fmt: str = typer.Option("json", "--format", "-f", help="Report format: json, md, html."),
    targets_file: Optional[Path] = typer.Option(None, "--targets", help="Path to targets.yaml."),
    db: Optional[str] = typer.Option(None, "--db", help="SQLite database path."),
) -> None:
    """Run the four-phase BOLA/IDOR scan against an allowlisted target."""
    target_cfg = _load_target_or_exit(target, targets_file)

    if not attest:
        console.print(Panel(ATTESTATION_STATEMENT, title="Ownership Attestation", border_style="yellow"))
        if not typer.confirm(f"Confirm you own or have written permission to test '{target_cfg.name}'?"):
            console.print("[red]Aborted without sending any probe.[/red]")
            raise typer.Exit(code=1)

    attestation = Attestation(
        statement=ATTESTATION_STATEMENT,
        attested_at=utcnow(),
        source="cli",
        target=target_cfg.name,
    )

    try:
        plan = asyncio.run(
            preview_plan(target_cfg, state_changing=state_changing, spec_override=spec, har_override=har)
        )
    except PolicyError as exc:
        console.print(f"[red]Policy refused:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_plan(plan)

    if state_changing and not confirm_scope:
        if not typer.confirm("Proceed with state-changing probes on setup-created objects?"):
            console.print("[red]Aborted before cross-test.[/red]")
            raise typer.Exit(code=1)
        confirm_scope = True

    run = asyncio.run(
        run_scan(
            target_cfg,
            attestation=attestation,
            state_changing=state_changing,
            confirm_scope=confirm_scope,
            spec_override=spec,
            har_override=har,
            use_agent=not no_agent,
        )
    )
    run.config_snapshot = public_snapshot(target_cfg)
    save_run(run, db_path=db)

    if run.status == "failed":
        console.print(f"[red]Scan failed:[/red] {run.error}")
        raise typer.Exit(code=1)

    card = run.scorecard
    if card:
        console.print(
            Panel(
                f"Run [bold]{run.id}[/bold] finished in {card.duration_s:.2f}s ({card.requests_sent} requests)\n"
                f"Vulnerable: [red bold]{card.vulnerable}[/red bold] | "
                f"Denied: [green]{card.denied}[/green] | "
                f"Inconclusive: [yellow]{card.inconclusive}[/yellow] | "
                f"Ops tested: {card.operations_tested}/{card.operations_discovered}",
                title="AuthGuard Scorecard",
                border_style="cyan",
            )
        )
    for finding in run.findings:
        if finding.verdict == Verdict.vulnerable:
            sev = finding.severity.value.upper() if finding.severity else "INFO"
            console.print(f"  [red][{sev}][/red] {finding.title} ({finding.request_line})")

    if output is not None:
        write_report(run, output, fmt=fmt)
        console.print(f"[green]Report written to[/green] {output}")


@app.command()
def report(
    run_id: str = typer.Argument(..., help="Run ID from the AuthGuard store."),
    fmt: str = typer.Option("md", "--format", "-f", help="Output format: json, md, html."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write report to file."),
    db: Optional[str] = typer.Option(None, "--db", help="SQLite database path."),
) -> None:
    """Export a stored run as JSON, Markdown, or HTML."""
    run = get_run(run_id, db_path=db)
    if run is None:
        console.print(f"[red]Run not found:[/red] {run_id}")
        raise typer.Exit(code=1)
    if output is not None:
        write_report(run, output, fmt=fmt)
        console.print(f"[green]Wrote {fmt} report to[/green] {output}")
    else:
        if fmt == "md":
            console.print(render_markdown(run))
        elif fmt == "json":
            from authguard.report.export import render_json

            typer.echo(render_json(run))
        elif fmt == "html":
            from authguard.report.export import render_html

            typer.echo(render_html(run))
        else:
            console.print(f"[red]Unsupported format:[/red] {fmt}")
            raise typer.Exit(code=2)


@app.command()
def bench(
    target: str = typer.Option(
        "vulnshop", "--target", help="Benchmark target (vulnshop, vampi, crapi, juiceshop, or all)."
    ),
    live_url: Optional[str] = typer.Option(None, "--url", help="Optional running lab URL (e.g. http://127.0.0.1:8090)."),
    output: Optional[Path] = typer.Option(Path("bench/scorecard.json"), "--output", "-o"),
    export_demo: bool = typer.Option(False, "--export-demo", help="Also export static demo bundle."),
    targets_file: Optional[Path] = typer.Option(None, "--targets", help="Path to targets.yaml."),
    db: Optional[str] = typer.Option(None, "--db", help="SQLite database path."),
) -> None:
    """Run the AuthGuard benchmark harness and compute Recall, Precision, False Positives, Time."""
    from bench.runner import run_benchmark

    result, runs = asyncio.run(
        run_benchmark(target_filter=target, live_url=live_url, targets_file=targets_file)
    )
    save_benchmark(result["id"], result, db_path=db)
    for r in runs:
        save_run(r, db_path=db)

    table = Table(title="AuthGuard Benchmark Scorecard")
    table.add_column("Target", style="cyan")
    table.add_column("Known Bugs", justify="right")
    table.add_column("Found", justify="right", style="green")
    table.add_column("False Positives", justify="right", style="yellow")
    table.add_column("Recall", justify="right")
    table.add_column("Precision", justify="right")
    table.add_column("Ops Tested", justify="right")
    table.add_column("Time", justify="right")

    for row in result["targets"]:
        table.add_row(
            row["target"],
            str(row["known_bugs"]),
            str(row["found"]),
            str(row["false_positives"]),
            f"{row['recall'] * 100:.0f}%",
            f"{row['precision'] * 100:.0f}%",
            str(row["operations_tested"]),
            f"{row['duration_s']:.2f}s",
        )
    console.print(table)

    if output is not None:
        import json

        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2), encoding="utf-8")
        console.print(f"[green]Scorecard saved to[/green] {output}")

    if export_demo:
        out_dir = export_static_demo(runs, result, Path("dashboard/public/demo"))
        console.print(f"[green]Static demo exported to[/green] {out_dir}")


@app.command("export-demo")
def export_demo(
    out_dir: Path = typer.Option(Path("dashboard/public/demo"), "--out", help="Static demo directory."),
    db: Optional[str] = typer.Option(None, "--db", help="SQLite database path."),
) -> None:
    """Export stored runs and the latest benchmark for read-only static dashboard hosting."""
    summaries = list_runs(limit=20, db_path=db)
    runs = [r for s in summaries if (r := get_run(s["id"], db_path=db)) is not None]
    bench_data = get_latest_benchmark(db_path=db)
    dest = export_static_demo(runs, bench_data, out_dir)
    console.print(f"[green]Exported {len(runs)} run(s) to[/green] {dest}")


@app.command()
def targets(
    targets_file: Optional[Path] = typer.Option(None, "--targets", help="Path to targets.yaml."),
) -> None:
    """List all allowlisted targets configured in targets.yaml."""
    _, loaded = load_targets(targets_file)
    table = Table(title="Allowlisted Targets")
    table.add_column("Name", style="cyan")
    table.add_column("Base URL", style="white")
    table.add_column("Owned", justify="center")
    table.add_column("State-Changing", justify="center")
    table.add_column("Personas")
    for t in loaded.values():
        table.add_row(
            t.name,
            t.base_url,
            "yes" if t.owned else "no",
            "yes" if t.allow_state_changing else "no",
            ", ".join(p.id for p in t.personas),
        )
    console.print(table)


@app.command("add-target")
def add_target(
    name: str = typer.Argument(..., help="Short target name (e.g. myapi)."),
    base_url: str = typer.Option(..., "--url", help="Base URL (e.g. http://127.0.0.1:4000)."),
    spec_url: Optional[str] = typer.Option(None, "--spec", help="OpenAPI spec URL or file path."),
    har_path: Optional[str] = typer.Option(None, "--har", help="HAR file path if no OpenAPI spec."),
    probe_path: str = typer.Option("/api/me", "--probe", help="Authenticated identity probe path."),
    login_path: str = typer.Option("/api/login", "--login-path", help="Bearer login POST path."),
    targets_file: Path = typer.Option(Path("targets.yaml"), "--targets", help="Path to targets.yaml."),
) -> None:
    """Append a new allowlisted target skeleton to targets.yaml."""
    import yaml

    raw = yaml.safe_load(targets_file.read_text(encoding="utf-8")) or {}
    existing = [t.get("name") for t in (raw.get("targets") or []) if isinstance(t, dict)]
    if name in existing:
        console.print(f"[red]Target '{name}' already exists in {targets_file}.[/red]")
        raise typer.Exit(code=1)

    spec_line = f"    spec_url: {spec_url}\n" if spec_url else (
        f"    har_path: {har_path}\n" if har_path else f"    spec_url: {base_url.rstrip('/')}/openapi.json\n"
    )
    block = (
        f"\n  - name: {name}\n"
        f"    base_url: {base_url.rstrip('/')}\n"
        f"    owned: true\n"
        f"    rate_limit_rps: 5\n"
        f"    request_budget: 400\n"
        f"    allow_state_changing: false\n"
        f"{spec_line}"
        f"    probe_path: {probe_path}\n"
        f"    identity_field: username\n"
        f"    personas:\n"
        f"      - id: alice\n"
        f"        label: Alice\n"
        f"        role: user\n"
        f"        username: alice\n"
        f"        login:\n"
        f"          type: bearer\n"
        f"          method: POST\n"
        f"          path: {login_path}\n"
        f"          json:\n"
        f"            username: alice\n"
        f"            password: ${{ALICE_PASSWORD}}\n"
        f"          token_path: token\n"
        f"      - id: bob\n"
        f"        label: Bob\n"
        f"        role: user\n"
        f"        username: bob\n"
        f"        login:\n"
        f"          type: bearer\n"
        f"          method: POST\n"
        f"          path: {login_path}\n"
        f"          json:\n"
        f"            username: bob\n"
        f"            password: ${{BOB_PASSWORD}}\n"
        f"          token_path: token\n"
    )
    targets_file.write_text(targets_file.read_text(encoding="utf-8") + block, encoding="utf-8")
    console.print(f"[green]Added target '{name}' to {targets_file}.[/green]")


@app.command()
def up(
    no_lab: bool = typer.Option(False, "--no-lab", help="Skip starting the bundled VulnShop lab."),
) -> None:
    """Start VulnShop, the FastAPI service, and the Next.js dashboard in one command."""
    procs: list[subprocess.Popen] = []
    try:
        if not no_lab:
            procs.append(
                subprocess.Popen(
                    [sys.executable, "-m", "uvicorn", "lab.vulnshop.app:app", "--host", "127.0.0.1", "--port", "8090"]
                )
            )
        procs.append(
            subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", "8000"]
            )
        )
        npm = shutil.which("npm") or "npm"
        procs.append(
            subprocess.Popen([npm, "run", "dev"], cwd="dashboard")
        )
        console.print(
            Panel(
                "Dashboard: [cyan]http://127.0.0.1:3000[/cyan]\n"
                "API Docs:  [cyan]http://127.0.0.1:8000/docs[/cyan]\n"
                "VulnShop:  [cyan]http://127.0.0.1:8090[/cyan]\n\n"
                "[dim]Press Ctrl+C to stop all services.[/dim]",
                title="AuthGuard Running",
                border_style="green",
            )
        )
        while all(proc.poll() is None for proc in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping AuthGuard services...[/yellow]")
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    app()
