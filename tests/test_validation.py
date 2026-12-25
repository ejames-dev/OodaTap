"""Independent file-based evaluation and separation of private session data."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oodatap.benchmark.validation import CorpusError, HostLabel, run_validation, summarize
from oodatap.cli import app

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "validation.json"
HOST = "10.33.22.11"


def session(group="private-group", source="activity.jsonl", split="development"):
    return {
        "group": group,
        "split": split,
        "sources": {"jsonl": source},
        "hosts": {HOST: {"expected_alert": False, "monitored_seconds": 86400}},
    }


def write_manifest(root: Path, *sessions) -> Path:
    data = {"schema_version": 1, "origin": "synthetic", "sessions": sessions}
    path = root / "labels.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def activity(root: Path) -> None:
    event = {
        "kind": "action",
        "timestamp": 12,
        "end_ts": 13,
        "src_ip": HOST,
        "dst_ip": "10.0.0.3",
        "dst_port": 443,
    }
    (root / "activity.jsonl").write_text(json.dumps(event), encoding="utf-8")


def test_example_capture_hits_real_adapter_and_does_not_invent_exposure() -> None:
    report = run_validation(EXAMPLE)
    row = report.adapters["pcapng"]
    assert row.matrix.model_dump() == {"tp": 2, "tn": 3, "fp": 0, "fn": 0}
    assert row.precision == row.recall == 1
    assert row.false_alerts_per_1000_benign_host_days is None


def test_exposure_and_confusion_counts() -> None:
    benign = HostLabel(expected_alert=False, monitored_seconds=43200)
    positive = HostLabel(expected_alert=True, monitored_seconds=99999)
    rows = [(benign, True), (positive, False), (benign, False), (positive, True)]
    result = summarize(rows, sessions=1)
    assert result.precision == result.recall == 0.5
    assert result.benign_host_days == 1
    assert result.false_alerts_per_1000_benign_host_days == 1000
    rows.append((HostLabel(expected_alert=False), False))
    assert summarize(rows, sessions=2).false_alerts_per_1000_benign_host_days is None


def test_split_selection_and_aggregate_only_cli(tmp_path: Path) -> None:
    activity(tmp_path)
    (tmp_path / "unused.jsonl").write_text("not valid JSON", encoding="utf-8")
    manifest = write_manifest(tmp_path, session("other", "unused.jsonl"), session(split="held-out"))
    out = tmp_path / "results.json"
    args = ["validate", str(manifest), "--held-out", "-o", str(out)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    payload = out.read_text(encoding="utf-8")
    assert json.loads(payload) == json.loads(result.stdout)
    assert not any(key in payload for key in (HOST, "activity.jsonl", "private-group"))
    assert json.loads(payload)["split"] == "held-out"
    row = json.loads(payload)["adapters"]["jsonl"]
    assert row["precision"] is row["recall"] is None
    assert row["false_alerts_per_1000_benign_host_days"] == 0
    assert CliRunner().invoke(app, args).exit_code != 0
    assert out.read_text(encoding="utf-8") == payload


def test_multiple_views_never_pool_the_same_host_day(tmp_path: Path) -> None:
    activity(tmp_path)
    log = {"ts": 12, "duration": 1, "id.orig_h": HOST, "id.resp_h": "10.0.0.3"}
    (tmp_path / "conn.log").write_text(json.dumps(log), encoding="utf-8")
    record = session()
    record["sources"]["zeek"] = "conn.log"
    report = run_validation(write_manifest(tmp_path, record))
    assert set(report.adapters) == {"zeek", "jsonl"}
    assert all(m.benign_host_days == 1 for m in report.adapters.values())


def test_group_and_file_overlap_rejected(tmp_path: Path) -> None:
    activity(tmp_path)
    with pytest.raises(CorpusError, match="one split"):
        run_validation(write_manifest(tmp_path, session(), session(split="held-out")))
    with pytest.raises(CorpusError, match="Repeated"):
        run_validation(write_manifest(tmp_path, session(), session("another", split="held-out")))
    with pytest.raises(CorpusError, match="No sessions"):
        run_validation(write_manifest(tmp_path, session()), split="held-out")


def test_missing_hosts_and_bad_input_do_not_expose_labels(tmp_path: Path) -> None:
    activity(tmp_path)
    record = session()
    record["hosts"]["10.0.0.99"] = {"expected_alert": True}
    manifest = write_manifest(tmp_path, record)
    with pytest.raises(CorpusError, match="exactly"):
        run_validation(manifest)
    record["hosts"][HOST]["monitored_seconds"] = -1
    result = CliRunner().invoke(app, ["validate", str(write_manifest(tmp_path, record))])
    assert result.exit_code != 0
    assert HOST not in result.output


def test_outside_source_and_duplicate_keys_rejected(tmp_path: Path) -> None:
    activity(tmp_path)
    nested = tmp_path / "nested"
    nested.mkdir()
    path = write_manifest(nested, session(source="../activity.jsonl"))
    with pytest.raises(CorpusError, match="path"):
        run_validation(path)
    path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    with pytest.raises(CorpusError, match="Duplicate"):
        run_validation(path)


def test_unpaired_workloads_cannot_be_compared(tmp_path: Path) -> None:
    activity(tmp_path)
    (tmp_path / "conn.log").touch()
    other = session("other")
    other["sources"] = {"zeek": "conn.log"}
    with pytest.raises(CorpusError, match="same set"):
        run_validation(write_manifest(tmp_path, session(), other))


@pytest.mark.parametrize("second_split", ["development", "held-out"])
def test_zeek_auto_discovery_cannot_span_sessions(tmp_path: Path, second_split: str) -> None:
    for name in ("dev.log", "held.log", "ssl.log"):
        (tmp_path / name).touch()
    dev = session()
    held = session("other", split=second_split)
    dev["sources"] = {"zeek": "dev.log"}
    held["sources"] = {"zeek": "held.log"}
    with pytest.raises(CorpusError, match="sidecar"):
        run_validation(write_manifest(tmp_path, dev, held))
