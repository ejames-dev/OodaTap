"""Offline checks for the optional enterprise lab. No model download or live traffic."""

import json
from pathlib import Path

import pytest

from oodatap.benchmark.validation import CorpusError, run_validation
from oodatap.ingest.jsonl import read_jsonl


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    from enterprise_lab import run

    return run


def test_constrained_patch_loop_retries_without_executing_model_text(lab):
    published = []
    source = lab.edit_and_test(lambda task, choices: choices[-1], published.append)
    assert len(published) > 5
    assert len(source.splitlines()) == 5
    assert "def add(x, y): return x + y" in source
    assert "def remainder(x, y): return x % y" in source
    with pytest.raises(KeyError):
        lab.edit_and_test(lambda task, choices: "not-a-choice", published.append)


def fixture_sessions(lab, root):
    action = dict(
        kind="action",
        timestamp=40.5,
        end_ts=40.75,
        dst_port=42000,
        protocol="http",
        bytes_out=16,
        bytes_in=64,
        timing_quality="observed",
    )
    burst = dict(
        kind="tls_burst",
        timestamp=40.0,
        uplink_end_ts=40.125,
        downlink_start_ts=40.25,
        downlink_end_ts=40.375,
        uplink_bytes=320,
        downlink_bytes=180,
        downlink_record_count=2,
        is_llm_endpoint=True,
        dst_port=43000,
        timing_quality="derived",
        record_count_quality="observed",
    )
    sessions = []
    for category in lab.WORKLOADS:
        rows = [action, burst] if category == "coding-agent" else [action]
        sessions.append(lab.save_session(root, category, 1, rows))
    return {"schema_version": 1, "origin": "controlled-lab", "sessions": sessions}


def test_lab_workloads_round_trip_without_double_counting(lab, tmp_path: Path):
    data = fixture_sessions(lab, tmp_path)
    assert {s["split"] for s in data["sessions"]} == {"development"}
    assert len({s["group"] for s in data["sessions"]}) == 1
    burst, action = read_jsonl(tmp_path / "coding-agent-1.jsonl")
    assert burst.kind == "tls_burst" and burst.timestamp != 40.0
    assert action.timestamp - burst.timestamp == 0.5
    assert action.end_ts - action.timestamp == 0.25
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    report = run_validation(manifest)
    assert report.origin == "controlled-lab"
    assert report.adapters["jsonl"].sessions == 5
    assert report.adapters["jsonl"].benign_host_days is None
    assert set(report.by_workload) == set(lab.WORKLOADS)
    assert all(row["jsonl"].matrix.tn == 1 for row in report.by_workload.values())
    assert "loopback-pilot" not in report.model_dump_json()
    assert "127.0.0.1" not in report.model_dump_json()
    with pytest.raises(FileExistsError):
        lab.run(tmp_path, tmp_path, 1)


def test_workload_buckets_are_complete_and_not_free_text(lab, tmp_path: Path):
    data = fixture_sessions(lab, tmp_path)
    manifest = tmp_path / "manifest.json"
    del data["sessions"][0]["workload"]
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CorpusError, match="workload"):
        run_validation(manifest)
    data["sessions"][0]["workload"] = "private-name"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        run_validation(manifest)
