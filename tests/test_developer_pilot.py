"""Fictional metadata only. These checks do not establish enrollment or consent."""

import json
import sys
from pathlib import Path

import pytest

from oodatap.benchmark.study import lock_study, run_study
from oodatap.benchmark.validation import CorpusError
from oodatap.policy import load_policy


@pytest.fixture
def pilot(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import developer_pilot

    return developer_pilot


@pytest.fixture
def completed(pilot):
    data = pilot.template()
    for w in data["windows"].values():
        w.update(observation="active", monitored_seconds=600)
    return data


def encoded(data):
    return json.dumps(data).encode()


def benign(pilot, raw):
    sheet = pilot.blank_review(raw)
    sheet.labels = dict.fromkeys(sheet.labels, "benign")
    return sheet


@pytest.mark.parametrize("scope", ["task-only", "whole-host"])
def test_fictional_end_to_end(pilot, completed, tmp_path, scope):
    completed["coverage_scope"] = scope
    raw = encoded(completed)
    sheet = benign(pilot, raw).model_dump_json().encode()
    summary, manifest = pilot.prepare(raw, sheet, sheet)
    assert summary["included_seconds"] == 1800
    assert "w001" not in json.dumps(summary) and pilot.SOURCE not in json.dumps(summary)
    assert {s.split for s in manifest.sessions} == {"development"}
    assert len({s.group for s in manifest.sessions}) == 1
    # Never mark a dry-run result as a real participant observation.
    manifest.origin = "synthetic"
    for row in manifest.sessions:
        path = tmp_path / row.sources["jsonl"]
        path.parent.mkdir()
        path.write_text(
            json.dumps(
                {
                    "kind": "action",
                    "timestamp": 1,
                    "end_ts": 2,
                    "src_ip": pilot.SOURCE,
                    "dst_ip": "192.0.2.10",
                }
            )
        )
    path = tmp_path / "manifest.json"
    path.write_text(manifest.model_dump_json(exclude_none=True))
    policy = load_policy()
    result = run_study(path, policy, lock_study(path, policy)).adapters["jsonl"]
    assert result.groups == 1 and result.tn == 3
    if scope == "task-only":
        assert result.benign_host_days is None
    else:
        assert result.benign_host_days == pytest.approx(1800 / 86400)


def test_exclusions_are_not_negatives(pilot, completed):
    completed["windows"]["w001"]["observation"] = "silent"
    completed["windows"]["w002"].update(observation="outage", monitored_seconds=509)
    raw = encoded(completed)
    first = benign(pilot, raw)
    second = first.model_copy(deep=True)
    second.labels["w003"] = "uncertain"
    summary, manifest = pilot.prepare(
        raw, first.model_dump_json().encode(), second.model_dump_json().encode()
    )
    assert manifest is None
    assert summary["exclusions"] == {"silent": 1, "outage": 1, "disagreement": 1}
    assert summary["included_seconds"] == 0


@pytest.mark.parametrize(
    "update",
    [
        {"observation": "pending"},
        {"monitored_seconds": 599},
        {"start_offset_s": 599},
        {"monitored_seconds": True},
        {"observation": "outage"},
        {"notes": "private"},
    ],
)
def test_invalid_metadata(pilot, completed, update):
    completed["windows"]["w002"].update(update)
    with pytest.raises(ValueError):
        pilot.parse_ledger(encoded(completed))


@pytest.mark.parametrize("fault", ["stale", "missing", "pending"])
def test_reject_bad_reviews(pilot, completed, fault):
    raw = encoded(completed)
    one = benign(pilot, raw)
    two = one.model_copy(deep=True)
    if fault == "stale":
        raw += b"\n"
    elif fault == "missing":
        two.labels.pop("w003")
    else:
        two.labels["w002"] = "pending"
    with pytest.raises(CorpusError):
        pilot.prepare(raw, one.model_dump_json().encode(), two.model_dump_json().encode())


def test_cli_rejects_reused_sheet_and_prevents_overwrite(pilot, completed, tmp_path, monkeypatch):
    ledger = tmp_path / "ledger.json"
    raw = encoded(completed)
    ledger.write_bytes(raw)
    sheet = tmp_path / "review.json"
    sheet.write_text(benign(pilot, raw).model_dump_json())
    for args in [["check", str(ledger), str(sheet), str(sheet)], ["template", str(ledger)]]:
        monkeypatch.setattr(sys, "argv", ["pilot", *args])
        with pytest.raises(SystemExit) as error:
            pilot.main()
        assert error.value.code == 2
    assert ledger.read_bytes() == raw
