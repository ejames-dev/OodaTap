"""Private development locks, group resampling and version gates."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oodatap.benchmark.study import (
    DRAWS,
    StudyReport,
    clustered,
    compare_reports,
    lock_study,
    read_record,
    run_study,
)
from oodatap.benchmark.validation import CorpusError, HostLabel
from oodatap.cli import app
from oodatap.policy import load_policy

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/validation.json"


def test_groups_not_individual_hosts():
    positive = HostLabel(expected_alert=True)
    negative = HostLabel(expected_alert=False, monitored_seconds=86400)
    groups = {str(i): [(positive, i < 6), (negative, i < 2)] for i in range(10)}
    result = clustered(groups, 10)
    assert result == clustered(dict(reversed(list(groups.items()))), 10)
    assert (result.tp, result.fp, result.tn, result.fn) == (6, 2, 8, 4)
    assert result.metrics["precision"].value == 0.75
    assert result.metrics["f1"].value == pytest.approx(2 / 3)
    assert result.metrics["false_alerts_per_1000_benign_host_days"].value == 200
    recall = result.metrics["recall"]
    assert recall.valid_draws == DRAWS and recall.interval95[0] < 0.6 < recall.interval95[1]
    # Duplicating every row inside its cluster must not shrink intervals.
    twice = clustered({k: group * 2 for k, group in groups.items()}, 20)
    assert twice.metrics == result.metrics
    assert clustered({"single": groups["0"] * 50}, 50).metrics["recall"].status == "too_few_groups"


def test_undefined_and_degenerate_intervals():
    label = HostLabel(expected_alert=False, monitored_seconds=86400)
    groups = {str(i): [(label, False)] for i in range(12)}
    result = clustered(groups, 12)
    assert result.metrics["f1"].status == "undefined"
    rate = result.metrics["false_alerts_per_1000_benign_host_days"]
    assert rate.value == 0 and rate.status == "degenerate" and rate.interval95 is None
    groups["0"] = [(HostLabel(expected_alert=False), True), (HostLabel(expected_alert=True), False)]
    metrics = clustered(groups, 12).metrics
    assert metrics["recall"].status == "insufficient_draws"
    assert metrics["false_alerts_per_1000_benign_host_days"].value is None


@pytest.fixture
def corpus(tmp_path):
    path = tmp_path / "manifest.json"
    dev = {
        "group": "private-group",
        "split": "development",
        "sources": {"zeek": "conn.log"},
        "hosts": {"192.0.2.1": {"expected_alert": False}},
    }
    held = dict(dev, group="reserve", split="held-out", sources={"jsonl": "reserved.jsonl"})
    (tmp_path / "conn.log").write_text(
        json.dumps({"ts": 10, "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2", "id.resp_p": 22})
    )
    (tmp_path / "reserved.jsonl").write_text("not parseable")
    path.write_text(
        json.dumps({"schema_version": 1, "origin": "synthetic", "sessions": [dev, held]})
    )
    return path


def test_lock_never_reads_held_out_and_rejects_drift(corpus, monkeypatch):
    policy = load_policy()
    original = Path.open

    def guarded(path, *args, **kwargs):
        assert path.name != "reserved.jsonl"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded)
    lock = lock_study(corpus, policy)
    report = run_study(corpus, policy, lock)
    assert report.adapters["zeek"].tn == 1
    assert not any(
        s in report.model_dump_json() for s in ("private-group", "192.0.2.1", "conn.log")
    )
    changed = policy.model_copy(deep=True)
    changed.scoring.alert_threshold = 0.99
    with pytest.raises(CorpusError):
        run_study(corpus, changed, lock, allow_version_change=True)
    for name in ["ssl.log", "conn.log", "manifest.json"]:
        file = corpus.parent / name
        data = file.read_bytes() if file.exists() else None
        file.write_bytes((data or b"") + b" ")
        with pytest.raises(CorpusError):
            run_study(corpus, policy, lock, allow_version_change=True)
        if data is None:
            file.unlink()
        else:
            file.write_bytes(data)


def test_version_change_requires_explicit_candidate(corpus, monkeypatch):
    import oodatap.benchmark.study as study

    policy = load_policy()
    lock = lock_study(corpus, policy)
    before = run_study(corpus, policy, lock)
    monkeypatch.setattr(study, "__version__", "candidate")
    with pytest.raises(CorpusError):
        run_study(corpus, policy, lock)
    after = run_study(corpus, policy, lock, allow_version_change=True)
    assert not compare_reports(before, after)["regression"]
    with pytest.raises(CorpusError):
        compare_reports(after, before)


def test_cli_replay_and_severity_gate(tmp_path):
    runner = CliRunner()
    lock, base, other = [str(tmp_path / name) for name in ["lock.json", "base.json", "other.json"]]
    create = ["lock-study", str(EXAMPLE), "--out", lock]
    assert runner.invoke(app, create).exit_code == 0
    assert runner.invoke(app, create).exit_code == 2
    for target in (base, other):
        assert (
            runner.invoke(app, ["study", str(EXAMPLE), "--lock", lock, "--out", target]).exit_code
            == 0
        )
    assert Path(base).read_bytes() == Path(other).read_bytes()
    command = ["compare-studies", base, other]
    assert runner.invoke(app, command).exit_code == 0
    report = read_record(Path(other), StudyReport)
    report.adapters["pcapng"].positive_intrusions -= 1
    Path(other).write_text(report.model_dump_json())
    result = runner.invoke(app, command)
    assert result.exit_code == 1 and json.loads(result.stdout)["regression"]
    report.lock.inputs_sha256 = "1" * 64
    Path(other).write_text(report.model_dump_json())
    assert runner.invoke(app, command).exit_code == 2


def test_reject_modified_ssl_sidecar_and_duplicate_locks(corpus):
    sidecar = corpus.with_name("ssl.log")
    sidecar.write_text("")
    policy = load_policy()
    lock = lock_study(corpus, policy)
    sidecar.write_text("changed")
    with pytest.raises(CorpusError):
        run_study(corpus, policy, lock)
    record = corpus.with_name("lock.json")
    record.write_text('{"origin":"synthetic",' + lock.model_dump_json()[1:])
    with pytest.raises(CorpusError):
        read_record(record, type(lock))


def test_interval_report_roundtrip(tmp_path):
    policy = load_policy()
    report = run_study(EXAMPLE, policy, lock_study(EXAMPLE, policy))
    groups = {str(i): [(HostLabel(expected_alert=True), i % 2 == 0)] for i in range(10)}
    report.adapters["pcapng"] = clustered(groups, 10)
    path = tmp_path / "study.json"
    path.write_text(report.model_dump_json())
    assert read_record(path, StudyReport) == report
