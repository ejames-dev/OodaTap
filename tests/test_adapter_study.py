"""Offline unit checks for the optional replay study; no external sensors required."""

import json
from pathlib import Path

import pytest

from oodatap.benchmark.generator import generate_scenario
from oodatap.detectors.engine import OodaTapEngine
from oodatap.schemas import ActionEvent

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def study(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "examples"))
    import adapter_study

    return adapter_study


def test_timestamp_tolerance_does_not_hide_other_differences(study):
    event = ActionEvent(timestamp=1, end_ts=2, src_ip="127.0.0.1", dst_ip="127.0.0.2")
    other = event.model_copy(update={"timestamp": 1.00000025})
    assert 0 < study.compare_events([event], [other], 1e-6) < 1e-6
    with pytest.raises(ValueError):
        study.compare_events([event], [other], 0)
    with pytest.raises(ValueError):
        study.compare_events([event], [event.model_copy(update={"bytes_in": 1})], 1e-6)
    with pytest.raises(ValueError):
        study.compare_events([event], [], 1e-6)


def test_missing_and_unlabeled_hosts_are_not_paired(study):
    engine = OodaTapEngine()
    benign = engine.analyze_events(generate_scenario("human_admin").events).host_verdicts[0]
    alert = engine.analyze_events(
        generate_scenario("autonomous_agent_intrusion").events
    ).host_verdicts[0]
    totals = {}
    study.accumulate(
        totals,
        {"a": False, "b": True},
        {
            "pcap": {"a": benign, "b": alert},
            "zeek": {"a": alert, "c": alert},
        },
    )
    assert totals["pcap"]["observed_tp"] == 1
    assert totals["pcap"]["paired_tp"] == 0
    assert totals["zeek"]["missing"] == totals["zeek"]["extra"] == 1
    assert totals["zeek"]["unlabeled_alerts"] == 1
    assert totals["zeek"]["paired_fp"] == 1
    assert totals["zeek"]["same_alert"] == 0
    assert totals["zeek"]["observed_fn"] == 0


def test_public_replay_is_pinned_to_development(study, tmp_path):
    assert set(study.PUBLIC) == {4, 5}
    (tmp_path / "4.log").write_bytes(b"not the pinned log")
    with pytest.raises(ValueError, match="pinned"):
        study.public_case(tmp_path, 4, tmp_path)


@pytest.mark.parametrize("cohort", ["synthetic", "iot23"])
def test_published_aggregate_denominators(cohort):
    path = ROOT / "docs" / "results" / f"adapter-{cohort}.json"
    study = json.loads(path.read_text(encoding="utf-8"))
    views = study["views"]
    assert views["pcap"] == views["pcapng"] == views["jsonl"]
    for row in views.values():
        assert sum(row[f"paired_{c}"] for c in ("tp", "tn", "fp", "fn")) == row["common"]
        observed = sum(row[f"observed_{c}"] for c in ("tp", "tn", "fp", "fn"))
        assert row["labeled"] == observed + row["missing"]
        assert row["same_verdict"] <= row["same_alert"] <= row["common"]
