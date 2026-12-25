"""Opt-in evidence notes must not affect decisions or other exported fields."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oodatap.cli import app
from oodatap.detectors.engine import OodaTapEngine
from oodatap.report.annotations import annotate_evidence
from oodatap.schemas import (
    ActionEvent,
    AnalysisReport,
    CouplerEvidence,
    EvidenceQuality,
    KinematicsEvidence,
    SawtoothEvidence,
)

TRACES = Path(__file__).resolve().parents[1] / "examples/sample_traces"


@pytest.mark.parametrize(
    ("coupling", "changed", "alert_changed"), [(0, True, True), (0.54, False, False)]
)
def test_fallback_and_internal_coverage(coupling, changed, alert_changed):
    engine = OodaTapEngine()
    actions = [
        engine.policy.classify_action(
            ActionEvent(
                timestamp=i,
                end_ts=i + 1,
                src_ip="10.0.0.1",
                dst_ip=dst,
                dst_port=445,
                bytes_in=10 if i else 0,
                bytes_out=20,
                timing_quality=quality,
            )
        )
        for i, (dst, quality) in enumerate(
            [
                ("10.0.0.2", "unavailable"),
                ("10.0.0.2", "estimated"),
                ("10.0.0.2", "observed"),
                ("192.0.2.1", "estimated"),
            ]
        )
    ]
    host = engine.decide_host(
        "10.0.0.1",
        [],
        actions,
        SawtoothEvidence(score=0),
        CouplerEvidence(score=coupling),
        KinematicsEvidence(score=0.7),
    )
    report = AnalysisReport(
        source_path="private",
        adapter="synthetic",
        analyzed_at_epoch=1,
        total_events=4,
        host_verdicts=[host],
    )
    before = report.model_dump(), engine.policy.model_dump()
    note = annotate_evidence(report, engine.policy)[host.host_ip]
    assert before == (report.model_dump(), engine.policy.model_dump())
    assert note.fallback_changed_score
    assert note.fallback_changed_verdict is changed
    assert note.fallback_changed_alert is alert_changed
    assert note.internal_timing == {
        EvidenceQuality.ESTIMATED: 1,
        EvidenceQuality.UNAVAILABLE: 1,
        EvidenceQuality.OBSERVED: 1,
    }
    assert note.internal_zero_response_bytes == 1
    assert note.sensitive_two_way_actions == 2
    assert note.sensitive_two_way_targets == 1
    assert "10.0." not in note.model_dump_json()
    assert any("No coupled cycle" in text for text in note.explanations)


@pytest.mark.parametrize(
    ("name", "all_hosts", "code"),
    [
        ("mixed_enterprise.pcapng", True, 2),
        ("mixed_enterprise.pcapng", False, 2),
        ("benign_dev_agent.pcap", False, 0),
        ("zeek_sample_conn.log", False, 2),
        ("hybrid_intrusion.jsonl", False, 2),
    ],
)
def test_annotation_only_changes_new_fields(tmp_path, name, all_hosts, code):
    def run(enabled):
        html = tmp_path / "timeline.html"
        ecs = tmp_path / "events.jsonl"
        args = [
            "analyze",
            str(TRACES / name),
            "--fail-on-alert",
            "--ecs-out",
            str(ecs),
            "--html",
            str(html),
        ]
        if all_hosts:
            args.append("--include-benign-ecs")
        if enabled:
            args.append("--annotate-evidence")
        result = CliRunner().invoke(app, args)
        assert result.exit_code == code, result.exception
        page = html.read_text(encoding="utf-8")
        assert ("Evidence context" in result.stdout) is enabled
        assert ("Evidence context" in page) is enabled
        assert ("evidence_annotation" in page) is enabled
        records = [json.loads(line) for line in ecs.read_text().splitlines()]
        for record in records:
            if enabled:
                note = record["oodatap"].pop("evidence_annotation")
                assert note["coupled_cycles"] == record["oodatap"]["evidence"]["coupled_cycles"]
                assert note["explanations"][-1] in page
        return records

    assert run(False) == run(True)
