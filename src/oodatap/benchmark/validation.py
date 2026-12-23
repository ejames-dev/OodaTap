"""Evaluate labeled host sessions through real file adapters, without exporting raw telemetry."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Sequence
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.base import load_events
from oodatap.policy import PolicyConfig
from oodatap.schemas import AnalysisReport

Split = Literal["development", "held-out"]
Adapter = Literal["pcap", "pcapng", "jsonl", "zeek", "suricata"]
Origin = Literal["synthetic", "consented", "authorized-lab", "public-lab", "controlled-lab"]
Workload = Literal["coding-agent", "build-install", "administration", "ci-cd", "workstation"]


class CorpusError(ValueError):
    """Input diagnostics safe to display without raw paths, labels or events."""


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise CorpusError("Duplicate key in validation manifest")
    return result


class ManifestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class HostLabel(ManifestModel):
    expected_alert: StrictBool
    monitored_seconds: Annotated[float, Field(strict=True, gt=0)] | None = None


class Session(ManifestModel):
    group: str = Field(min_length=1, pattern=r"^[A-Za-z0-9_-]+$")
    split: Split
    workload: Workload | None = None
    sources: dict[Adapter, Path] = Field(min_length=1)
    hosts: dict[str, HostLabel] = Field(min_length=1)

    @model_validator(mode="after")
    def check_addresses(self) -> Self:
        for host in self.hosts:
            ip_address(host)
        return self


class Manifest(ManifestModel):
    schema_version: Literal[1]
    origin: Origin
    sessions: list[Session] = Field(min_length=1)


class ConfusionMatrix(BaseModel):
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0


class AdapterMetrics(BaseModel):
    sessions: int
    matrix: ConfusionMatrix
    precision: float | None
    recall: float | None
    benign_host_days: float | None
    false_alerts_per_1000_benign_host_days: float | None


class ValidationReport(BaseModel):
    schema_version: Literal[1] = 1
    origin: Origin
    split: Split
    adapters: dict[Adapter, AdapterMetrics]
    by_workload: dict[Workload, dict[Adapter, AdapterMetrics]] = Field(default_factory=dict)


def summarize(rows: Sequence[tuple[HostLabel, bool]], sessions: int) -> AdapterMetrics:
    """Count one verdict per host/session. Never infer exposure from event timestamps."""
    counts = ConfusionMatrix()
    seconds = 0.0
    complete = True
    for label, alert in rows:
        if label.expected_alert:
            counts.tp += int(alert)
            counts.fn += int(not alert)
        else:
            counts.fp += int(alert)
            counts.tn += int(not alert)
            if label.monitored_seconds is None:
                complete = False
            else:
                seconds += label.monitored_seconds
    days = seconds / 86400 if complete and seconds else None
    predicted = counts.tp + counts.fp
    positives = counts.tp + counts.fn
    return AdapterMetrics(
        sessions=sessions,
        matrix=counts,
        precision=counts.tp / predicted if predicted else None,
        recall=counts.tp / positives if positives else None,
        benign_host_days=days,
        false_alerts_per_1000_benign_host_days=1000 * counts.fp / days if days else None,
    )


def _source(root: Path, relative: Path) -> Path:
    path = (root / relative).resolve()
    if relative.is_absolute() or not path.is_relative_to(root) or not path.is_file():
        raise CorpusError("Invalid corpus path")
    return path


def select_sessions(
    manifest: Path, split: Split
) -> tuple[Origin, list[tuple[int, Session, Adapter, Path]]]:
    """Check the complete manifest before reading any selected telemetry."""
    corpus = Manifest.model_validate(
        json.loads(manifest.read_bytes(), object_pairs_hook=_unique_keys)
    )
    root = manifest.resolve().parent
    selected: list[tuple[int, Session, Adapter, Path]] = []
    seen: set[Path] = set()
    sidecars: dict[Path, Split] = {}
    groups: dict[str, Split] = {}
    for index, session in enumerate(corpus.sessions, 1):
        if groups.setdefault(session.group, session.split) != session.split:
            raise CorpusError("Related sessions must stay in one split")
        for adapter, relative in session.sources.items():
            source = _source(root, relative)
            if source in seen or source in sidecars:
                raise CorpusError("Repeated corpus source")
            seen.add(source)
            if adapter == "zeek":
                # The Zeek adapter automatically reads a sibling ssl.log.
                sibling = source.with_name("ssl.log")
                if sibling.exists() and sibling != source:
                    ssl = _source(root, sibling.relative_to(root))
                    if ssl in seen or sidecars.setdefault(ssl, session.split) != session.split:
                        raise CorpusError("Overlapping Zeek sidecar")
            if session.split == split:
                selected.append((index, session, adapter, source))
    if not selected:
        raise CorpusError("No sessions in requested split")

    # Only compare adapters over paired workloads, never over different subsets.
    adapters = selected[0][1].sources.keys()
    if any(session.sources.keys() != adapters for _, session, _, _ in selected):
        raise CorpusError("Use the same set of adapters for every session in the selected split")

    if any(session.workload is None for _, session, _, _ in selected) and any(
        session.workload is not None for _, session, _, _ in selected
    ):
        raise CorpusError("Provide workload categories for all selected sessions or none")

    return corpus.origin, selected


def analyze_session(
    engine: OodaTapEngine, index: int, session: Session, adapter: Adapter, path: Path
) -> AnalysisReport:
    """Fail closed on parsing errors or incomplete label coverage."""
    try:
        _, events = load_events(path, fmt=adapter, policy=engine.policy)
        report = engine.analyze_events(events, adapter=adapter)
    except Exception as exc:
        # Adapter errors may contain private record contents. Fail the entire run.
        raise CorpusError(f"Session {index}: cannot analyze {adapter} input") from exc
    if {host.host_ip for host in report.host_verdicts} != set(session.hosts):
        raise CorpusError(
            f"Session {index}: labels must cover exactly the observed {adapter} hosts"
        )
    return report


def run_validation(
    manifest: Path, split: Split = "development", policy: PolicyConfig | None = None
) -> ValidationReport:
    """Validate split boundaries first, then analyze only the selected sessions."""
    origin, selected = select_sessions(manifest, split)
    adapters = selected[0][1].sources.keys()
    engine = OodaTapEngine(policy=policy)
    rows: dict[tuple[Workload | None, Adapter], list[tuple[HostLabel, bool]]] = defaultdict(list)
    counts: dict[tuple[Workload | None, Adapter], int] = defaultdict(int)
    for index, session, adapter, path in selected:
        report = analyze_session(engine, index, session, adapter, path)
        alerts = {host.host_ip for host in report.alerting_hosts}
        observations = [(label, ip in alerts) for ip, label in session.hosts.items()]
        # A closed category vocabulary prevents arbitrary group IDs entering reports.
        for bucket in {None, session.workload}:
            rows[bucket, adapter].extend(observations)
            counts[bucket, adapter] += 1

    def metrics(bucket: Workload | None) -> dict[Adapter, AdapterMetrics]:
        return {
            adapter: summarize(rows[bucket, adapter], counts[bucket, adapter])
            for adapter in sorted(adapters)
        }

    workloads = {bucket for bucket, _ in rows if bucket is not None}
    return ValidationReport(
        origin=origin,
        split=split,
        adapters=metrics(None),
        by_workload={bucket: metrics(bucket) for bucket in sorted(workloads)},
    )
