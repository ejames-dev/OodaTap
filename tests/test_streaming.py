"""Frame streaming must preserve packet order and reject incomplete records."""

import struct
from pathlib import Path

import pytest

from oodatap.ingest.base import load_events
from oodatap.ingest.pcap import MAX_RECORD_BYTES, iter_capture_frames

TRACES = Path(__file__).resolve().parents[1] / "examples/sample_traces"


@pytest.mark.parametrize("filename", ["hybrid_intrusion.pcap", "mixed_enterprise.pcapng"])
def test_loader_does_not_buffer_capture(filename, monkeypatch, tmp_path):
    path = TRACES / filename
    truncated = tmp_path / filename
    truncated.write_bytes(path.read_bytes()[:-1])

    def deny(*args):
        pytest.fail("whole-file read")

    monkeypatch.setattr(Path, "read_bytes", deny)
    assert load_events(path)[1]
    with pytest.raises(ValueError, match="Truncated"):
        load_events(truncated)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_incremental_classic_and_length_guard(tmp_path, endian):
    path = tmp_path / "input.pcap"
    header = struct.pack(endian + "IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    packet = struct.pack(endian + "IIII", 2, 500000000, 3, 3) + b"abc"
    path.write_bytes(header + packet + struct.pack(endian + "IIII", 1, 0, MAX_RECORD_BYTES + 1, 0))
    frames = iter_capture_frames(path)
    assert next(frames) == (2.5, 1, b"abc")
    with pytest.raises(ValueError, match="oversized"):
        next(frames)


def test_pcapng_section_order_and_bad_trailer(tmp_path):
    def section(endian):
        def block(kind, body):
            n = len(body) + 12
            return struct.pack(endian + "II", kind, n) + body + struct.pack(endian + "I", n)

        header = block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
        interface = block(1, struct.pack(endian + "HHI", 1, 0, 65535))
        packet = block(6, struct.pack(endian + "IIIII", 0, 0, 2000000, 3, 3) + b"abc\0")
        return header + interface + packet

    path = tmp_path / "mixed.pcapng"
    path.write_bytes(section(">") + section("<"))
    assert list(iter_capture_frames(path)) == [(2.0, 1, b"abc")] * 2
    path.write_bytes(section("<")[:-4] + bytes(4))
    with pytest.raises(ValueError, match="Mismatched"):
        list(iter_capture_frames(path))


def test_scan_is_aggregate_only(monkeypatch):
    import json

    from typer.testing import CliRunner

    from oodatap.cli import app
    from oodatap.detectors.engine import OodaTapEngine

    def deny(*args, **kwargs):
        pytest.fail("unexpected detection")

    monkeypatch.setattr(OodaTapEngine, "analyze_events", deny)
    path = TRACES / "mixed_enterprise.pcapng"
    result = CliRunner().invoke(app, ["scan-capture", str(path)])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert set(payload) == {"file_bytes", "frames", "captured_frame_bytes"}
    assert (
        0
        < payload["frames"]
        < payload["captured_frame_bytes"]
        < payload["file_bytes"]
        == path.stat().st_size
    )
