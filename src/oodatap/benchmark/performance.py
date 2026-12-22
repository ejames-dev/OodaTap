"""Repeatable, warm-cache PCAPNG ingestion and host analysis measurements."""

from __future__ import annotations

import gc
import platform
import tracemalloc
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from pydantic import BaseModel

from oodatap import __version__
from oodatap.benchmark.generator import generate_mixed_enterprise_events
from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.base import load_events
from oodatap.ingest.pcap import write_pcapng_from_events
from oodatap.schemas import AnalysisReport, TelemetryEvent


class Measurement(BaseModel):
    groups: int
    hosts: int
    events: int
    capture_bytes: int
    samples_seconds: list[float]
    median_seconds: float
    events_per_second: float
    peak_python_bytes: int


class PerformanceReport(BaseModel):
    oodatap_version: str = __version__
    python_version: str = platform.python_version()
    system: str = platform.system()
    machine: str = platform.machine()
    seed: int
    repeats: int
    measurements: list[Measurement]


def _write_workload(path: Path, groups: int, seed: int) -> None:
    events: list[TelemetryEvent] = []
    for group in range(groups):
        batch, hosts = generate_mixed_enterprise_events(seed=seed + group)
        # Each five-host batch must stay distinct when the engine groups by source IP.
        addresses = {ip: f"10.200.{group}.{i}" for i, ip in enumerate(sorted(hosts), 1)}
        events.extend(e.model_copy(update={"src_ip": addresses[e.src_ip]}) for e in batch)
    write_pcapng_from_events(events, path)


def _measure(path: Path, groups: int, repeats: int) -> Measurement:
    engine = OodaTapEngine()

    def analyze() -> AnalysisReport:
        adapter, events = load_events(path, policy=engine.policy)
        return engine.analyze_events(events, source_path=str(path), adapter=adapter)

    analyze()  # Warm imports, caches, and file pages before sampling.
    samples = []
    for _ in range(repeats):
        gc.collect()
        start = perf_counter()
        report = analyze()
        samples.append(perf_counter() - start)
        del report

    # Measure allocations separately: tracing adds substantial execution overhead.
    gc.collect()
    tracemalloc.start()
    try:
        report = analyze()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    elapsed = median(samples)
    return Measurement(
        groups=groups,
        hosts=len(report.host_verdicts),
        events=report.total_events,
        capture_bytes=path.stat().st_size,
        samples_seconds=samples,
        median_seconds=elapsed,
        events_per_second=report.total_events / elapsed,
        peak_python_bytes=peak,
    )


def run_performance(
    groups: tuple[int, ...] = (1, 3, 5), repeats: int = 3, seed: int = 500
) -> PerformanceReport:
    """Measure increasing host counts. Do not interfere with an active allocation tracer."""
    if not groups or any(not 1 <= n <= 20 for n in groups) or repeats < 1 or seed < 0:
        raise ValueError("Use 1–20 groups per workload, positive repeats, and a nonnegative seed.")
    if tracemalloc.is_tracing():
        raise RuntimeError("Run performance measurements without an existing tracemalloc session.")
    measurements = []
    with TemporaryDirectory() as directory:
        path = Path(directory) / "mixed.pcapng"
        for n in groups:
            _write_workload(path, n, seed)
            measurements.append(_measure(path, n, repeats))
    return PerformanceReport(seed=seed, repeats=repeats, measurements=measurements)
