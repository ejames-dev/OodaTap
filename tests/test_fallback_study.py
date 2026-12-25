"""Offline safety checks for paired severity experiments."""

from pathlib import Path

import pytest

from oodatap.schemas import ActionEvent, CouplerEvidence, KinematicsEvidence, SawtoothEvidence


@pytest.fixture
def study(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import fallback_study

    return fallback_study


def test_masking_fallback_preserves_weighted_score_and_original(study):
    engine, alternate = study.engines()
    original = engine.policy.model_dump()
    host = engine.decide_host(
        "192.0.2.1",
        [],
        [],
        SawtoothEvidence(score=0),
        CouplerEvidence(score=0),
        KinematicsEvidence(score=0.7),
    )
    evidence = host.model_dump()
    result = study.levels(host, alternate)
    assert result["baseline"] == result["baseline_intrusion_cycle"] == 1
    assert result["baseline_alert_cycle"] == result["no_fallback"] == 0
    assert host.model_dump() == evidence
    assert engine.policy.model_dump() == original
    # Kinematics alone is insufficient, but its 0.175 weighted term is still present.
    host = engine.decide_host(
        "192.0.2.1",
        [],
        [],
        SawtoothEvidence(score=0),
        CouplerEvidence(score=0.54),
        KinematicsEvidence(score=0.7),
    )
    assert study.levels(host, alternate)["no_fallback"] == 1


@pytest.mark.parametrize("cycles", [0, 1])
def test_downgrade_is_not_suppression(study, cycles):
    engine, alternate = study.engines()
    host = engine.decide_host(
        "192.0.2.1",
        [],
        [],
        SawtoothEvidence(score=1, turn_count=5),
        CouplerEvidence(score=1, coupled_cycle_count=cycles),
        KinematicsEvidence(score=0),
    )
    result = study.levels(host, alternate)
    assert result["baseline"] == result["no_fallback"] == 2
    assert result["baseline_intrusion_cycle"] == (2 if cycles else 1)
    assert result["baseline_alert_cycle"] == (2 if cycles else 0)


def test_windows_assign_starts_once_and_trace_counts_once(study):
    events = [
        ActionEvent(timestamp=t, end_ts=t + 5, src_ip="192.0.2.1", dst_ip="192.0.2.2")
        for t in (299, 300, 301)
    ]
    assert list(study.windows(events, 300)) == [events[:1], events[1:]]
    result = study.trace(events, "192.0.2.1", 300, *study.engines(), "zeek")
    assert study.count([result])["baseline"] == {"alerts": 0, "intrusions": 0}
    with pytest.raises(ValueError, match="coverage"):
        study.trace(events, "192.0.2.2", 300, *study.engines(), "zeek")


def test_unverified_capture_fails_before_sensor(study, tmp_path):
    path = tmp_path / "other.pcap"
    path.write_bytes(b"wrong capture")
    with pytest.raises(ValueError, match="pinned"):
        study.run(path)
