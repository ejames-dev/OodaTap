"""Offline fixture checks; no external tools or public capture required."""

import json
from pathlib import Path

import pytest


@pytest.fixture
def study(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import cic_monday

    return cic_monday


def test_scope_and_nonoverlapping_windows(tmp_path, study):
    listed = sorted(study.INSIDERS)[0]
    records = [
        {"ts": ts, "id.orig_h": src, "id.resp_h": "203.0.113.2", "id.resp_p": 443, "uid": str(i)}
        for i, (ts, src) in enumerate(
            [(299, listed), (300, listed), (301, listed), (600, "192.0.2.1")]
        )
    ]
    (tmp_path / "conn.log").write_text("\n".join(map(json.dumps, records)))
    (tmp_path / "ssl.log").write_text(json.dumps({"uid": "1", "server_name": "example.org"}))
    report = study.summarize_logs(tmp_path)
    assert report["active_windows"] == report["active_host_windows"] == 2
    assert report["observed_listed_hosts"] == report["unlisted_originators"] == 1
    assert report["included_tls_bursts"] == 3
    assert report["excluded_connections"] == 1
    assert report["true_negatives"] == 2
    assert report["benign_host_days"] is None
    assert listed not in json.dumps(report)


def test_no_replay_of_other_inputs(tmp_path, study):
    path = tmp_path / "other.pcap"
    path.write_bytes(b"not the Monday capture")
    with pytest.raises(ValueError, match="pinned"):
        study.replay(path)


def test_requires_paired_view(tmp_path, study):
    with pytest.raises(ValueError, match="SSL"):
        study.summarize_logs(tmp_path)
