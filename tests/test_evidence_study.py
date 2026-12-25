"""Decision-only calibration checks; no external sensor or telemetry required."""

from collections import Counter
from pathlib import Path

import pytest

from oodatap.schemas import (
    ActionEvent,
    CouplerEvidence,
    EvidenceQuality,
    KinematicsEvidence,
    SawtoothEvidence,
)


@pytest.fixture
def study(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import evidence_study

    return evidence_study


def fallback_host(engine, targets, *, cycles=0, timing=EvidenceQuality.ESTIMATED):
    actions = [
        engine.policy.classify_action(
            ActionEvent(
                timestamp=i,
                end_ts=i + 1,
                src_ip="10.0.0.1",
                dst_ip=f"10.0.1.{n}",
                dst_port=445,
                bytes_in=10,
                bytes_out=10,
                timing_quality=timing,
            )
        )
        for i, n in enumerate(targets)
    ]
    return engine.decide_host(
        "10.0.0.1",
        [],
        actions,
        SawtoothEvidence(score=0),
        CouplerEvidence(score=0, coupled_cycle_count=cycles),
        KinematicsEvidence(score=0.9),
    )


@pytest.mark.parametrize("targets, repeated, multi", [([1], 0, 0), ([1, 1], 2, 0), ([1, 2], 2, 2)])
def test_ordinal_support_and_review_never_silence_alerts(study, targets, repeated, multi):
    engine, alternate = study.engines()
    host = fallback_host(engine, targets)
    before = host.model_dump()
    audit = Counter()
    scores = study.score(host, alternate, audit)
    assert scores["baseline"] == 2 and scores["no_fallback"] == 0
    assert scores["repeated"] == repeated and scores["multi_target"] == multi
    assert scores["review_multi_target"] == max(multi, 1)
    assert scores["review_repeated"] == max(repeated, 1)
    assert audit["confidence_ge_080"] == 1
    assert host.model_dump() == before


@pytest.mark.parametrize(
    "options",
    [{"cycles": 1}, {"timing": EvidenceQuality.OBSERVED}, {"timing": EvidenceQuality.DERIVED}],
)
def test_retains_cycle_or_better_timing(study, options):
    engine, alternate = study.engines()
    host = fallback_host(engine, [1], **options)
    scores = study.score(host, alternate, Counter())
    assert scores["multi_target"] == scores["baseline"] == 2


def test_mixed_coverage_and_unanswered_actions(study):
    engine, alternate = study.engines()
    host = fallback_host(engine, [1, 2], timing=EvidenceQuality.OBSERVED)
    host.actions[-1].timing_quality = EvidenceQuality.UNAVAILABLE
    host.actions[-1].bytes_in = 0
    audit = Counter()
    assert study.score(host, alternate, audit)["multi_target"] == 0
    assert audit["unavailable"] == 1


def test_unchanged_nonfallback(study):
    engine, alternate = study.engines()
    host = fallback_host(engine, [1])
    evidence = host.scores
    verdict = engine.decide_host(
        host.host_ip,
        [],
        host.actions,
        SawtoothEvidence(score=1, turn_count=6),
        CouplerEvidence(score=1),
        evidence.kinematics,
    )
    audit = Counter()
    assert set(study.score(verdict, alternate, audit).values()) == {2}
    assert not audit


def test_refuse_unverified_data(study, tmp_path):
    capture = tmp_path / "other.pcap"
    capture.write_bytes(b"not the pinned capture")
    with pytest.raises(ValueError, match="pinned"):
        study.run(capture)
