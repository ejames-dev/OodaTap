"""CLI smoke and exit-code tests via Typer CliRunner."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from oodatap.benchmark.generator import generate_scenario
from oodatap.cli import app
from oodatap.ingest.pcap import write_pcap_from_events

runner = CliRunner()


def test_cli_version() -> None:
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0
    assert "oodatap" in res.stdout


def test_cli_analyze_and_ingest_on_pcap(tmp_path: Path) -> None:
    sc = generate_scenario("hybrid_human_agent_intrusion", seed=303)
    pcap = write_pcap_from_events(sc.events, tmp_path / "case.pcap")
    html_out = tmp_path / "report.html"
    ecs_out = tmp_path / "alerts.jsonl"
    norm_out = tmp_path / "norm.jsonl"

    res_ingest = runner.invoke(app, ["ingest", str(pcap), "--out", str(norm_out)])
    assert res_ingest.exit_code == 0
    assert norm_out.exists()

    res_analyze = runner.invoke(
        app,
        [
            "analyze",
            str(pcap),
            "--html",
            str(html_out),
            "--ecs-out",
            str(ecs_out),
            "--fail-on-alert",
        ],
    )
    assert res_analyze.exit_code == 2
    assert html_out.exists()
    assert ecs_out.exists()
    assert "Evidence quality" in res_analyze.stdout
    assert "burst timing: derived" in html_out.read_text(encoding="utf-8")
    alert = json.loads(ecs_out.read_text(encoding="utf-8").splitlines()[0])["oodatap"]
    assert alert["evidence_quality"] == {
        "burst_timing": "derived",
        "record_count": "observed",
        "action_timing": "derived",
    }
    replay = runner.invoke(app, ["analyze", str(norm_out), "--ecs-out", str(ecs_out)])
    assert replay.exit_code == 0
    replay_alert = json.loads(ecs_out.read_text(encoding="utf-8").splitlines()[0])["oodatap"]
    for key in ("evidence_quality", "scores", "verdict"):
        assert replay_alert[key] == alert[key]


def test_cli_benchmark(tmp_path: Path) -> None:
    output = tmp_path / "benchmark.json"
    res = runner.invoke(
        app, ["benchmark", "--seeds", "2", "--handoff-tolerance", "1", "-o", str(output)]
    )
    assert res.exit_code == 0
    assert "OodaTap Benchmark Summary" in res.stdout
    assert "Individual handoffs" in res.stdout
    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["handoff_tolerance_s"] == 1
    metrics = result["handoff_metrics"]
    assert metrics["expected"] == 4
    assert metrics["detected"] == sum(len(e["handoff_predictions"]) for e in result["evaluations"])
    assert metrics["matched"] + metrics["missed"] == 4


def test_performance_cli_exports_samples(tmp_path: Path) -> None:
    output = tmp_path / "reports" / "performance.json"
    result = runner.invoke(
        app,
        [
            "performance",
            "--groups",
            "1",
            "--groups",
            "2",
            "--seed",
            "500",
            "--repeats",
            "1",
            "--out",
            str(output),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["seed"] == 500
    rows = data["measurements"]
    assert [r["hosts"] for r in rows] == [5, 10]
    assert rows[1]["events"] > rows[0]["events"] > 0
    for row in rows:
        assert row["capture_bytes"] > 0
        assert row["peak_python_bytes"] > 0
        assert row["samples_seconds"] == [row["median_seconds"]]
        assert row["events_per_second"] == row["events"] / row["median_seconds"]


def test_performance_cli_rejects_invalid_sizes() -> None:
    for option, value in [("--groups", "0"), ("--groups", "21"), ("--repeats", "0")]:
        assert runner.invoke(app, ["performance", option, value]).exit_code == 2
