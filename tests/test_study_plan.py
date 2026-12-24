"""Metadata-only preflight tests. None of the named telemetry files exist."""

import json

import pytest

from oodatap.benchmark.validation import CorpusError


@pytest.fixture
def check(monkeypatch):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    from check_study_plan import check_plan

    return lambda data: check_plan(json.dumps(data).encode())


@pytest.fixture
def plan():
    return {
        "schema_version": 1,
        "origin": "consented",
        "sessions": [
            {
                "split": split,
                "workload": "workstation",
                "group": f"group-{i}",
                "sources": {"zeek": f"private-{i}/conn.log"},
                "hosts": {"192.0.2.1": {"expected_alert": False, "monitored_seconds": 3600}},
            }
            for i, split in enumerate(["development", "held-out"])
        ],
    }


def test_no_file_access_or_identifying_output(check, plan):
    report = check(plan)
    assert report["splits"]["held-out"] == {"sessions": 1, "groups": 1}
    assert all(value not in json.dumps(report) for value in ("192.0.2.1", "group-1", "private-"))
    assert report == check(plan)


@pytest.mark.parametrize(
    "field,value",
    [
        ("group", "group-0"),
        ("split", "development"),
        ("workload", "ci-cd"),
        ("sources", {"zeek": "PRIVATE-0/conn.log"}),
        ("sources", {"zeek": "../outside"}),
        ("sources", {"jsonl": "second.jsonl"}),
        ("hosts", {"192.0.2.1": {"expected_alert": False}}),
    ],
)
def test_rejects_incomplete_or_overlapping_design(check, plan, field, value):
    plan["sessions"][1][field] = value
    with pytest.raises(CorpusError):
        check(plan)


def test_lab_requires_independent_positive_and_negative_cases(check, plan):
    plan["origin"] = "authorized-lab"
    with pytest.raises(CorpusError, match="positive"):
        check(plan)
    for row in plan["sessions"]:
        row["hosts"]["192.0.2.2"] = {"expected_alert": True}
    assert check(plan)["origin"] == "authorized-lab"
    plan["origin"] = "consented"
    with pytest.raises(CorpusError, match="benign"):
        check(plan)
