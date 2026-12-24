"""Synthetic development checks. No independent labels or personal records."""

import hashlib
import json
from pathlib import Path

import pytest

from oodatap.benchmark.validation import CorpusError


@pytest.fixture
def study(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import evaluate_transitions as module

    dev = {
        "group": "example",
        "split": "development",
        "sources": {"jsonl": "dev.jsonl"},
        "hosts": {"192.0.2.1": {"expected_alert": False}},
    }
    reserve = dict(dev, group="reserve", split="held-out", sources={"jsonl": "reserved.jsonl"})
    (tmp_path / "reserved.jsonl").write_text("must not parse")
    (tmp_path / "dev.jsonl").write_text(
        json.dumps(
            {
                "kind": "action",
                "src_ip": "192.0.2.1",
                "dst_ip": "192.0.2.2",
                "dst_port": 443,
                "timestamp": 10,
                "end_ts": 11,
            }
        )
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"schema_version": 1, "origin": "synthetic", "sessions": [reserve, dev]})
    )
    row = {
        "start": 0,
        "end": 20,
        "clock_error_s": 1,
        "initial": "human_operator",
        "changes": [{"timestamp": 10, "to_regime": "autonomous_agent"}],
    }
    ledger = {
        "schema_version": 1,
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "split": "development",
        "sessions": {"2": {"192.0.2.1": row}},
    }

    def run():
        path = tmp_path / "ledger.json"
        path.write_text(json.dumps(ledger))
        return module.evaluate(manifest, path)

    return run, ledger, row


def test_scores_miss_and_negative_without_reading_reserve(study):
    run, _, row = study
    report = run()
    metrics = report["adapters"]["jsonl"]
    assert metrics["missed"] == 1 and metrics["recall"] == 0
    assert metrics["mean_absolute_error_s"] is None
    assert "192.0.2.1" not in json.dumps(report) and "absolute_errors_s" not in metrics
    row["changes"] = []
    assert run()["adapters"]["jsonl"]["recall"] is None


@pytest.mark.parametrize(
    "change",
    [
        {"timestamp": 10, "to_regime": "human_operator"},
        {"timestamp": 20, "to_regime": "autonomous_agent"},
        {"timestamp": 0, "to_regime": "autonomous_agent"},
    ],
)
def test_invalid_timeline(study, change):
    run, _, row = study
    row["changes"] = [change]
    with pytest.raises(ValueError):
        run()


def test_clock_exclusion(study):
    run, _, row = study
    row["clock_error_s"] = 1.01
    with pytest.raises(CorpusError, match="eligible"):
        run()


@pytest.mark.parametrize(
    "field,value", [("split", "held-out"), ("sessions", {}), ("manifest_sha256", "f" * 64)]
)
def test_revision_split_and_coverage(study, field, value):
    run, ledger, _ = study
    ledger[field] = value
    with pytest.raises(ValueError):
        run()


def test_wrong_clock_epoch_rejected_even_without_detections(study):
    run, _, row = study
    row.update(start=100, end=120, changes=[])
    with pytest.raises(CorpusError, match="window"):
        run()


def test_direction_scored_after_matching_at_boundary(study, monkeypatch):
    import evaluate_transitions as module

    from oodatap.schemas import HandoffEvent

    run, _, _ = study
    analyze = module.analyze_session

    def with_detection(*args):
        report = analyze(*args)
        report.host_verdicts[0].scores.kinematics.handoffs.append(
            HandoffEvent(
                timestamp=15,
                from_regime="autonomous_agent",
                to_regime="human_operator",
                confidence=1,
                rationale="test",
            )
        )
        return report

    monkeypatch.setattr(module, "analyze_session", with_detection)
    metrics = run()["adapters"]["jsonl"]
    assert metrics["matched"] == metrics["wrong_direction"] == 1
    assert metrics["direction_accuracy"] == 0
    assert metrics["mean_absolute_error_s"] == 5
