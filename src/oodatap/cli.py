"""Typer + Rich command-line interface for OodaTap."""

from __future__ import annotations

import json
from contextlib import contextmanager
from math import isfinite
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from yaml import YAMLError

from oodatap import __version__
from oodatap.benchmark.ablation import run_ablation
from oodatap.benchmark.evaluate import run_benchmark
from oodatap.benchmark.generator import generate_corpus
from oodatap.benchmark.iot23 import REVISION, prepare_iot23
from oodatap.benchmark.performance import run_performance
from oodatap.benchmark.study import (
    StudyLock,
    StudyReport,
    compare_reports,
    lock_study,
    read_record,
    run_study,
)
from oodatap.benchmark.validation import CorpusError, run_validation
from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.base import load_events
from oodatap.ingest.jsonl import write_jsonl
from oodatap.ingest.pcap import iter_capture_frames
from oodatap.policy import load_policy
from oodatap.report.annotations import annotate_evidence
from oodatap.report.ecs import write_ecs_jsonl
from oodatap.report.html import write_html_report
from oodatap.schemas import VerdictLevel

app = typer.Typer(
    name="oodatap",
    help="Passive network detection for autonomous and hybrid human+agentic OODA loops.",
    no_args_is_help=True,
)
console = Console()

_VERDICT_STYLE: dict[VerdictLevel, str] = {
    VerdictLevel.HYBRID_HUMAN_AGENT_INTRUSION: "bold red",
    VerdictLevel.AGENTIC_OODA_INTRUSION: "bold bright_red",
    VerdictLevel.SUSPICIOUS_LOOP: "bold yellow",
    VerdictLevel.BENIGN_DEV_AGENT: "cyan",
    VerdictLevel.SCRIPTED_AUTOMATION: "magenta",
    VerdictLevel.BENIGN: "green",
}


@app.command()
def analyze(
    source: Path = typer.Argument(
        ..., exists=True, help="Input .pcap/.pcapng, Zeek log, Suricata EVE, or JSONL."
    ),
    fmt: str = typer.Option(
        "auto", "--format", "-f", help="Adapter: auto|pcap|pcapng|zeek|suricata|jsonl."
    ),
    policy: Path | None = typer.Option(None, "--policy", "-p", help="Custom YAML policy path."),
    ssl_log: Path | None = typer.Option(None, "--ssl-log", help="Optional Zeek ssl.log path."),
    html_out: Path | None = typer.Option(
        None, "--html", help="Write interactive HTML timeline report."
    ),
    ecs_out: Path | None = typer.Option(
        None, "--ecs-out", help="Write Elastic Common Schema JSONL alerts."
    ),
    include_benign_ecs: bool = typer.Option(
        False, "--include-benign-ecs", help="Include benign hosts in ECS output."
    ),
    show_evidence: bool = typer.Option(
        False,
        "--annotate-evidence",
        help="Explain fallback and evidence gaps in CLI, HTML and ECS without changing alerts.",
    ),
    fail_on_alert: bool = typer.Option(
        False, "--fail-on-alert", help="Exit with code 2 if any host triggers an intrusion alert."
    ),
) -> None:
    """Analyze network telemetry for encrypted agentic OODA loops and human<->agent handoffs."""
    cfg = load_policy(policy)
    adapter, events = load_events(source, fmt=fmt, policy=cfg, ssl_log=ssl_log)
    engine = OodaTapEngine(policy=cfg)
    report = engine.analyze_events(events, source_path=str(source), adapter=adapter)

    annotations = annotate_evidence(report, cfg) if show_evidence else None
    table = Table(title=f"OodaTap Analysis — {source.name} ({adapter}, {len(events)} events)")
    table.add_column("Host IP", style="bold")
    table.add_column("Verdict")
    table.add_column("Composite", justify="right")
    table.add_column("Sawtooth", justify="right")
    table.add_column("Coupler", justify="right")
    table.add_column("Kinematics", justify="right")
    table.add_column("Cycles", justify="right")
    table.add_column("Handoffs", justify="right")
    table.add_column("Lateral", justify="right")

    for hv in report.host_verdicts:
        style = _VERDICT_STYLE.get(hv.verdict, "white")
        table.add_row(
            hv.host_ip,
            f"[{style}]{hv.verdict.value}[/{style}]",
            f"{hv.scores.composite:.2f}",
            f"{hv.scores.sawtooth.score:.2f}",
            f"{hv.scores.coupler.score:.2f}",
            f"{hv.scores.kinematics.score:.2f}",
            str(hv.scores.coupler.coupled_cycle_count),
            str(len(hv.scores.kinematics.handoffs)),
            str(hv.sensitive_lateral_actions),
        )

    console.print(table)
    for hv in report.host_verdicts:
        console.print(f"  [dim]•[/dim] {hv.summary}")
        quality = ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in hv.evidence_quality.items())
        console.print(f"    Evidence quality — {quality}")
        if annotations is not None:
            console.print("    Evidence context (informational only):")
            for line in annotations[hv.host_ip].explanations:
                console.print(f"      {line}", markup=False)

    if html_out is not None:
        written_html = write_html_report(report, html_out, annotations=annotations)
        console.print(f"[green]Wrote HTML timeline report:[/green] {written_html}")

    if ecs_out is not None:
        written_ecs = write_ecs_jsonl(
            report, ecs_out, include_benign=include_benign_ecs, annotations=annotations
        )
        console.print(f"[green]Wrote ECS JSONL alerts:[/green] {written_ecs}")

    if fail_on_alert and report.alerting_hosts:
        raise typer.Exit(code=2)


@app.command()
def ingest(
    source: Path = typer.Argument(
        ..., exists=True, help="Raw .pcap/.pcapng, Zeek log, or Suricata EVE file."
    ),
    output: Path = typer.Option(..., "--out", "-o", help="Output normalized OodaTap JSONL path."),
    fmt: str = typer.Option(
        "auto", "--format", "-f", help="Adapter: auto|pcap|pcapng|zeek|suricata|jsonl."
    ),
    policy: Path | None = typer.Option(None, "--policy", "-p", help="Custom YAML policy path."),
    ssl_log: Path | None = typer.Option(None, "--ssl-log", help="Optional Zeek ssl.log path."),
) -> None:
    """Normalize raw network telemetry into OodaTap's canonical burst/action JSONL schema."""
    cfg = load_policy(policy)
    adapter, events = load_events(source, fmt=fmt, policy=cfg, ssl_log=ssl_log)
    out = write_jsonl(events, output)
    console.print(f"[green]Normalized {len(events)} events ({adapter}) -> {out}[/green]")


@app.command()
def benchmark(
    seeds_per_class: int = typer.Option(
        5, "--seeds", "-n", min=1, max=50, help="Traces per class."
    ),
    tolerance: float = typer.Option(
        5.0,
        "--handoff-tolerance",
        min=0,
        help="Matching window in seconds on either side of each label.",
    ),
    output: Path | None = typer.Option(None, "--out", "-o", help="Save benchmark metrics as JSON."),
    base_seed: int = typer.Option(100, "--base-seed", help="Base PRNG seed for reproducibility."),
    policy: Path | None = typer.Option(None, "--policy", "-p", help="Custom YAML policy path."),
) -> None:
    """Run the reproducible 5-class OodaTap detection benchmark."""
    cfg = load_policy(policy)
    if not isfinite(tolerance):
        raise typer.BadParameter("Handoff tolerance must be finite.")
    res = run_benchmark(
        seeds_per_class=seeds_per_class,
        base_seed=base_seed,
        policy=cfg,
        handoff_tolerance_s=tolerance,
    )
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")

    summary = (
        f"Traces: [bold]{res.total_traces}[/bold]  |  "
        f"Precision: [bold green]{res.precision:.1%}[/bold green]  |  "
        f"Recall: [bold green]{res.recall:.1%}[/bold green]  |  "
        f"F1: [bold cyan]{res.f1_score:.1%}[/bold cyan]\n"
        f"Exact 5-Class Accuracy: [bold]{res.exact_verdict_accuracy:.1%}[/bold]  |  "
        f"Benign Dev-Agent FPR: [bold]{res.benign_dev_agent_fpr:.1%}[/bold]  |  "
        f"Trace Handoff Recall: [bold]{res.handoff_recall:.1%}[/bold]"
    )
    console.print(Panel(summary, title="OodaTap Benchmark Summary", border_style="cyan"))

    def percent(value: float | None) -> str:
        return f"{value:.1%}" if value is not None else "n/a"

    h = res.handoff_metrics
    mae = h.mean_absolute_error_s
    error = f"{mae:.3f}s" if mae is not None else "n/a"
    console.print(
        Panel(
            f"Expected: {h.expected} | Detected: {h.detected} | Matched: {h.matched} | "
            f"Missed: {h.missed} | Extra: {h.extra}\n"
            f"Time precision: {percent(h.precision)} | Time recall: {percent(h.recall)}\n"
            f"Direction accuracy: {percent(h.direction_accuracy)} | "
            f"Wrong direction: {h.wrong_direction} | "
            f"Mean absolute error: {error}",
            title=f"Individual handoffs (±{tolerance:g}s)",
        )
    )

    table = Table(title="Per-Class Breakdown")
    table.add_column("Scenario Class", style="bold")
    table.add_column("Traces", justify="right")
    table.add_column("Alerts", justify="right")
    table.add_column("Exact Match", justify="right")
    table.add_column("Composite", justify="right")
    table.add_column("Sawtooth", justify="right")
    table.add_column("Coupler", justify="right")
    table.add_column("Kinematics", justify="right")

    for cls_name, stats in res.per_class_summary.items():
        table.add_row(
            cls_name,
            str(stats["count"]),
            str(stats["alerts"]),
            f"{stats['exact_matches']}/{stats['count']}",
            f"{stats['mean_composite']:.2f}",
            f"{stats['mean_sawtooth']:.2f}",
            f"{stats['mean_coupler']:.2f}",
            f"{stats['mean_kinematics']:.2f}",
        )
    console.print(table)


@app.command("prepare-iot23")
def prepare_iot23_cmd(
    source: Path = typer.Argument(..., help="Local folder with pinned benign 4.log, 5.log, 7.log."),
    output: Path = typer.Option(Path("validation-data") / REVISION, "--out", "-o"),
) -> None:
    """Prepare the public IoT-23 benign pilot offline, without running detection."""
    try:
        manifest = prepare_iot23(source, output)
    except CorpusError as exc:
        raise typer.BadParameter(str(exc)) from None
    except OSError:
        raise typer.BadParameter("Check the three source files and output permissions.") from None
    typer.echo(f"Prepared {REVISION}: {len(manifest.sessions)} sessions. No verdicts computed.")


@contextmanager
def _evaluation_policy(policy: Path | None):
    try:
        if policy is not None and not policy.is_file():
            raise CorpusError("Missing policy file")
        yield load_policy(policy)
    except CorpusError as exc:
        raise typer.BadParameter(str(exc)) from None
    except (OSError, ValueError, YAMLError):
        # Pydantic validation errors and parser exceptions can contain private records.
        raise typer.BadParameter(
            "Check manifest fields, split, policy, source files and exact host coverage. "
            "Private input details omitted."
        ) from None


def _emit_aggregate(payload: str, output: Path | None) -> None:
    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("x", encoding="utf-8") as stream:
                stream.write(payload + "\n")
        except OSError:
            raise typer.BadParameter("Choose a new, writable output file.") from None
    typer.echo(payload)


@app.command()
def ablate(
    manifest: Path | None = typer.Argument(
        None, help="Development manifest; omit for synthetic suite."
    ),
    seeds: int | None = typer.Option(
        None, "--seeds", min=1, max=50, help="Synthetic seeds per class (default 15)."
    ),
    policy: Path | None = typer.Option(None, "--policy", "-p"),
    output: Path | None = typer.Option(None, "--out", "-o", help="New aggregate JSON file."),
) -> None:
    """Compare baseline with four single-component removals. Never score held-out sessions."""
    if manifest is not None and seeds is not None:
        raise typer.BadParameter("--seeds only applies to the synthetic suite")
    with _evaluation_policy(policy) as cfg:
        result = run_ablation(manifest, seeds=seeds or 15, policy=cfg)
    _emit_aggregate(result.model_dump_json(indent=2), output)


@app.command()
def validate(
    manifest: Path = typer.Argument(..., help="Local versioned validation manifest."),
    held_out: bool = typer.Option(False, "--held-out", help="Evaluate only the held-out split."),
    policy: Path | None = typer.Option(None, "--policy", "-p"),
    output: Path | None = typer.Option(None, "--out", "-o", help="New aggregate JSON file."),
) -> None:
    """Evaluate labeled telemetry files; print aggregate results without host identifiers."""
    with _evaluation_policy(policy) as cfg:
        result = run_validation(
            manifest, split="held-out" if held_out else "development", policy=cfg
        )
    _emit_aggregate(result.model_dump_json(indent=2), output)


@app.command()
def scan_capture(source: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Count PCAP/PCAPNG frames offline, without flow reconstruction or detection."""
    frames = captured = 0
    try:
        for _, _, frame in iter_capture_frames(source):
            frames += 1
            captured += len(frame)
        size = source.stat().st_size
    except (OSError, ValueError, OverflowError):
        raise typer.BadParameter("Unreadable, unsupported or malformed capture.") from None
    typer.echo(json.dumps({"file_bytes": size, "frames": frames, "captured_frame_bytes": captured}))


@app.command("lock-study")
def lock_study_inputs(
    manifest: Path = typer.Argument(...),
    policy: Path | None = typer.Option(None, "--policy", "-p"),
    output: Path = typer.Option(..., "--out", "-o", help="New private development lock file."),
) -> None:
    """Pin development inputs, effective policy and runtime without scoring telemetry."""
    with _evaluation_policy(policy) as cfg:
        lock = lock_study(manifest, cfg)
    _emit_aggregate(lock.model_dump_json(indent=2), output)


@app.command()
def study(
    manifest: Path = typer.Argument(...),
    lock: Path = typer.Option(..., "--lock"),
    policy: Path | None = typer.Option(None, "--policy", "-p"),
    output: Path | None = typer.Option(None, "--out", "-o"),
    allow_version_change: bool = typer.Option(
        False,
        "--allow-version-change",
        help="Candidate run only: allow a different runtime, never different data or policy.",
    ),
) -> None:
    """Run a locked development comparison with group bootstrap intervals."""
    with _evaluation_policy(policy) as cfg:
        result = run_study(
            manifest, cfg, read_record(lock, StudyLock), allow_version_change=allow_version_change
        )
    _emit_aggregate(result.model_dump_json(indent=2), output)


@app.command()
def compare_studies(
    baseline: Path = typer.Argument(...),
    candidate: Path = typer.Argument(...),
    output: Path | None = typer.Option(None, "--out", "-o"),
) -> None:
    """Compare locked reports. Exit 1 for alert or intrusion count regressions."""
    with _evaluation_policy(None):
        result = compare_reports(
            read_record(baseline, StudyReport), read_record(candidate, StudyReport)
        )
    _emit_aggregate(json.dumps(result, indent=2), output)
    if result["regression"]:
        raise typer.Exit(code=1)


@app.command()
def performance(
    groups: list[int] | None = typer.Option(
        None,
        "--groups",
        min=1,
        max=20,
        help="Five-host groups per workload. Repeat for multiple sizes. Default: 1, 3, 5.",
    ),
    repeats: int = typer.Option(3, "--repeats", min=1, help="Timed passes per workload."),
    seed: int = typer.Option(500, "--seed", min=0),
    output: Path | None = typer.Option(None, "--out", "-o", help="Save raw samples as JSON."),
) -> None:
    """Measure PCAPNG ingestion and analysis, excluding generation and report rendering."""
    report = run_performance(tuple(groups or (1, 3, 5)), repeats, seed)
    table = Table(title=f"PCAPNG performance (seed {seed}, {repeats} timed passes)")
    for name in ("Hosts", "Events", "File MiB", "Median ms", "Events/s", "Python peak MiB"):
        table.add_column(name, justify="right")
    for row in report.measurements:
        table.add_row(
            str(row.hosts),
            str(row.events),
            f"{row.capture_bytes / 2**20:.2f}",
            f"{row.median_seconds * 1000:.1f}",
            f"{row.events_per_second:,.0f}",
            f"{row.peak_python_bytes / 2**20:.2f}",
        )
    console.print(table)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")


@app.command("generate-corpus")
def generate_corpus_cmd(
    output_dir: Path = typer.Option(Path("corpus"), "--out", "-o", help="Target directory."),
    seeds_per_class: int = typer.Option(2, "--seeds", "-n", min=1, max=25),
    no_pcap: bool = typer.Option(False, "--no-pcap", help="Skip writing binary .pcap files."),
) -> None:
    """Generate a labeled synthetic JSONL + binary .pcap corpus on disk."""
    scenarios = generate_corpus(
        output_dir=output_dir,
        seeds_per_class=seeds_per_class,
        write_pcaps=not no_pcap,
    )
    console.print(f"[green]Generated {len(scenarios)} labeled traces in {output_dir}[/green]")


@app.command()
def version() -> None:
    """Print the OodaTap version."""
    console.print(f"oodatap {__version__}")


if __name__ == "__main__":
    app()
