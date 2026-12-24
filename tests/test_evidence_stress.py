"""Generated-only checks for stress projections and reserve isolation."""

import json
from pathlib import Path

import pytest

from oodatap.benchmark.validation import CorpusError
from oodatap.schemas import ActionEvent, DirectionClass, EvidenceQuality


@pytest.fixture
def stress(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import evidence_stress

    return evidence_stress


def action(target):
    return ActionEvent(
        timestamp=1,
        end_ts=2,
        src_ip="10.0.1.1",
        dst_ip=target,
        dst_port=445,
        bytes_in=42,
        bytes_out=21,
        timing_quality=EvidenceQuality.OBSERVED,
    )


def test_projection_keeps_input_and_out_of_scope_observations(stress):
    events = [action("10.0.2.1"), action("10.0.2.2"), action("192.0.2.1")]
    events[2].direction_class = DirectionClass.EXTERNAL_BENIGN
    before = [a.model_dump() for a in events]
    changed = stress.projected(events, "combined")
    assert changed[0].dst_ip == changed[1].dst_ip
    assert changed[1].bytes_in == 0 and changed[1].bytes_out == 21
    assert changed[1].timing_quality == EvidenceQuality.UNAVAILABLE
    assert changed[2] == events[2]
    assert [a.model_dump() for a in events] == before
    assert stress.projected(events, "original") == events


def test_separate_loss_of_alert_and_severity(stress):
    result = stress.summarize([{"baseline": 2, "review_multi_target": 1, "multi_target": 0}])[
        "variants"
    ]
    assert result["review_multi_target"]["alerts_lost_vs_baseline"] == 0
    assert result["review_multi_target"]["intrusions_lost_vs_baseline"] == 1
    assert result["multi_target"]["alerts_lost_vs_baseline"] == 1
    with pytest.raises(ValueError, match="Review changed"):
        stress.summarize([{"baseline": 1, "review_multi_target": 0}])


@pytest.fixture
def fixture(tmp_path):
    records = [action("10.0.2.1"), action("10.0.2.2")]
    records[1].src_ip = "10.0.1.2"
    records[1].bytes_in = 0
    records[1].timing_quality = EvidenceQuality.UNAVAILABLE
    (tmp_path / "dev.jsonl").write_text("\n".join(r.model_dump_json() for r in records))
    (tmp_path / "reserve.jsonl").write_text("invalid, must not parse")
    dev = {
        "group": "dev",
        "split": "development",
        "hosts": {a.src_ip: {"expected_alert": i == 0} for i, a in enumerate(records)},
        "sources": {"jsonl": "dev.jsonl"},
    }
    reserve = dict(dev, group="reserve", split="held-out", sources={"jsonl": "reserve.jsonl"})
    return tmp_path / "plan.json", {
        "schema_version": 1,
        "origin": "authorized-lab",
        "sessions": [dev, reserve],
    }


def test_lab_uses_unmodified_development_only(stress, fixture):
    path, plan = fixture
    path.write_text(json.dumps(plan))
    result = stress.authorized(path)
    groups = result["adapters"]["jsonl"]
    assert groups["positive"]["one"]["observations"] == 1
    assert groups["negative"]["all"]["observations"] == 1
    assert (
        groups["negative"]["unavailable_timing_present"]
        == groups["negative"]["zero_response_bytes_present"]
    )
    assert "10.0." not in json.dumps(result)


@pytest.mark.parametrize("invalid", ["origin", "labels", "coverage"])
def test_lab_rejects_invalid_study(stress, fixture, invalid):
    path, plan = fixture
    hosts = plan["sessions"][0]["hosts"]
    if invalid == "origin":
        plan["origin"] = "consented"
    elif invalid == "labels":
        hosts["10.0.1.1"]["expected_alert"] = False
    else:
        hosts["10.0.1.3"] = {"expected_alert": False}
    path.write_text(json.dumps(plan))
    with pytest.raises(CorpusError):
        stress.authorized(path)
