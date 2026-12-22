"""Exercise shipped captures through the CLI without regenerating the fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oodatap.cli import app

TRACES = Path(__file__).resolve().parents[1] / "examples" / "sample_traces"
DEV = {"10.0.10.33": "benign_dev_agent"}
HYBRID = {"10.0.20.55": "hybrid_human_agent_intrusion"}
INTRUSIONS = {**HYBRID, "10.0.20.44": "agentic_ooda_intrusion"}
MIXED = {**DEV, **INTRUSIONS, "10.0.10.11": "benign", "10.0.10.22": "scripted_automation"}


@pytest.mark.parametrize(
    ("filename", "event_count", "hosts", "alerts"),
    [
        ("benign_dev_agent.pcap", 36, DEV, {}),
        ("hybrid_intrusion.pcap", 63, HYBRID, HYBRID),
        ("mixed_enterprise.pcapng", 214, MIXED, INTRUSIONS),
    ],
)
def test_capture_reports(
    tmp_path: Path,
    filename: str,
    event_count: int,
    hosts: dict[str, str],
    alerts: dict[str, str],
) -> None:
    runner = CliRunner()
    source = TRACES / filename
    html = tmp_path / "timeline.html"
    ecs = tmp_path / "alerts.jsonl"
    result = runner.invoke(
        app,
        ["analyze", str(source), "--html", str(html), "--ecs-out", str(ecs), "--fail-on-alert"],
    )
    assert result.exit_code == (2 if alerts else 0), (result.output, result.exception)

    # Timeline includes every host, even when the default ECS output is empty.
    timeline = html.read_text(encoding="utf-8")
    assert f"Total Events: {event_count}" in timeline
    assert f"Alerting Hosts: {len(alerts)} / {len(hosts)}" in timeline
    cards = timeline.split('<section class="host-card">')[1:]
    assert len(cards) == len(hosts)
    for ip, verdict in hosts.items():
        (card,) = [c for c in cards if f'<div class="host-ip">{ip}</div>' in c]
        assert f">{verdict.replace('_', ' ')}</span>" in card

    records = [json.loads(line) for line in ecs.read_text(encoding="utf-8").splitlines()]
    assert len(records) == len(alerts)
    assert {r["source"]["ip"]: r["event"]["action"] for r in records} == alerts
    for record in records:
        assert record["event"]["kind"] == "alert"
        assert record["oodatap"]["evidence_quality"]["burst_timing"] == "derived"
