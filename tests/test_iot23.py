"""Offline importer tests with miniature, invented Zeek rows, never downloaded data."""

import json
from hashlib import sha256
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oodatap.benchmark import iot23
from oodatap.benchmark.validation import CorpusError, run_validation
from oodatap.cli import app

HEADER = (
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
    "duration\torig_bytes\tresp_bytes\torig_ip_bytes\tresp_ip_bytes\tresp_pkts\t"
    "tunnel_parents   label   detailed-label\n"
)


def sample(label: str = "benign") -> bytes:
    rows = [HEADER]
    for ts in ("1500000000.25", "1500000001.75"):
        rows.append(
            f"{ts}\tprivateUID\t10.1.2.3\t55433\t203.0.113.99\t443\ttcp\tssl\t"
            f"0.75\t120\t420\t200\t500\t5\t-   {label}   -\n"
        )
    return "".join(rows).encode()


def pin_fixture(monkeypatch, root: Path, data: bytes) -> None:
    specs = tuple(
        iot23.Scenario(spec.number, spec.split, sha256(data).hexdigest())
        for spec in iot23.SCENARIOS
    )
    monkeypatch.setattr(iot23, "SCENARIOS", specs)
    for spec in specs:
        (root / f"{spec.number}.log").write_bytes(data)


def test_release_split_and_checksums() -> None:
    assert [(s.number, s.split) for s in iot23.SCENARIOS] == [
        (4, "development"),
        (5, "development"),
        (7, "held-out"),
    ]
    assert len({s.digest for s in iot23.SCENARIOS}) == 3
    assert all(len(bytes.fromhex(s.digest)) == 32 for s in iot23.SCENARIOS)


def test_prepare_and_validate_without_leaking_identifiers(tmp_path: Path, monkeypatch) -> None:
    pin_fixture(monkeypatch, tmp_path, sample())
    out = tmp_path / "pilot"
    args = ["prepare-iot23", str(tmp_path), "--out", str(out)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "CC BY 4.0" in (out / "NOTICE.txt").read_text(encoding="utf-8")
    text = (out / "scenario-4/conn.log").read_text(encoding="utf-8")
    for private in ("privateUID", "10.1.2.3", "203.0.113.99", "1500000000", "label", "benign"):
        assert private not in text
    first, second = map(json.loads, text.splitlines())
    assert first["id.orig_h"] == second["id.orig_h"]
    assert first["id.orig_h"] != first["id.resp_h"]
    assert second["ts"] - first["ts"] == 1.5
    assert first["resp_bytes"] == "420"
    report = run_validation(out / "manifest.json")
    assert report.origin == "public-lab"
    assert report.adapters["zeek"].sessions == 2
    assert report.adapters["zeek"].matrix.tn == 2
    assert report.adapters["zeek"].benign_host_days is None
    assert CliRunner().invoke(app, args).exit_code != 0
    assert (out / "scenario-4/conn.log").read_text(encoding="utf-8") == text


def test_changed_final_input_leaves_no_partial_corpus(tmp_path: Path, monkeypatch) -> None:
    pin_fixture(monkeypatch, tmp_path, sample())
    (tmp_path / "7.log").write_bytes(b"changed")
    out = tmp_path / "pilot"
    with pytest.raises(CorpusError, match="pinned"):
        iot23.prepare_iot23(tmp_path, out)
    assert not out.exists()


@pytest.mark.parametrize("label", ["unknown", "malicious", "-"])
def test_every_flow_must_be_benign(tmp_path: Path, monkeypatch, label: str) -> None:
    pin_fixture(monkeypatch, tmp_path, sample() + sample(label))
    with pytest.raises(CorpusError, match="non-benign"):
        iot23.prepare_iot23(tmp_path, tmp_path / "pilot")
