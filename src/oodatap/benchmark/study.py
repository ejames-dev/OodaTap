"""Private, repeatable development studies. No held-out scoring or identifiers in reports."""

from __future__ import annotations

import hashlib
import json
import platform
import random
from collections import defaultdict
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, Literal

import numpy as np
from pydantic import Field, model_validator

from oodatap import __version__
from oodatap.benchmark.validation import (
    Adapter,
    CorpusError,
    HostLabel,
    ManifestModel,
    Origin,
    _unique_keys,
    analyze_session,
    select_sessions,
    summarize,
)
from oodatap.detectors.engine import OodaTapEngine
from oodatap.policy import PolicyConfig
from oodatap.schemas import VerdictLevel

Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Metric = Literal["precision", "recall", "f1", "false_alerts_per_1000_benign_host_days"]
DRAWS = 2000
SEED = 1729
MIN_GROUPS = 10


class StudyLock(ManifestModel):
    schema_version: Literal[1] = 1
    method: Literal["host-alert-cluster-v1"] = "host-alert-cluster-v1"
    split: Literal["development"] = "development"
    origin: Origin
    manifest_sha256: Digest
    inputs_sha256: Digest
    policy_sha256: Digest
    baseline_runtime_sha256: Digest


class Estimate(ManifestModel):
    value: float | None
    interval95: tuple[float, float] | None
    valid_draws: int
    status: Literal["ok", "undefined", "too_few_groups", "insufficient_draws", "degenerate"]


class Results(ManifestModel):
    sessions: int = Field(gt=0)
    groups: int = Field(gt=0)
    tp: int = Field(ge=0)
    fp: int = Field(ge=0)
    tn: int = Field(ge=0)
    fn: int = Field(ge=0)
    positive_intrusions: int = Field(ge=0)
    negative_intrusions: int = Field(ge=0)
    benign_host_days: Annotated[float, Field(gt=0)] | None
    metrics: dict[Metric, Estimate]

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.groups > self.sessions
            or self.positive_intrusions > self.tp
            or self.negative_intrusions > self.fp
        ):
            raise ValueError("Inconsistent decision counts")
        values = _values(self.tp, self.fp, self.tn, self.fn, self.benign_host_days)
        if {k: v.value for k, v in self.metrics.items()} != values:
            raise ValueError("Inconsistent study metrics")
        return self


class StudyReport(ManifestModel):
    lock: StudyLock
    package_version: str
    source_sha256: Digest
    python_version: str
    dependencies: dict[str, str]
    draws: Literal[2000] = DRAWS
    seed: Literal[1729] = SEED
    minimum_groups: Literal[10] = MIN_GROUPS
    adapters: dict[Adapter, Results] = Field(min_length=1)


def read_record(path: Path, model):
    data = path.read_bytes()
    json.loads(data, object_pairs_hook=_unique_keys)
    return model.model_validate_json(data, strict=True)


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


def runtime():
    root = Path(__file__).resolve().parents[1]
    source = digest({p.relative_to(root).as_posix(): file_digest(p) for p in root.rglob("*.py")})
    return dict(
        package_version=__version__,
        source_sha256=source,
        python_version=platform.python_version(),
        dependencies={name: version(name) for name in ("numpy", "pydantic", "PyYAML")},
    )


def lock_study(manifest: Path, policy: PolicyConfig) -> StudyLock:
    before = file_digest(manifest)
    origin, selected = select_sessions(manifest, "development")
    files = []
    for index, _, adapter, path in selected:
        sibling = path.with_name("ssl.log")
        ssl = None
        if adapter == "zeek" and sibling != path and sibling.exists():
            ssl = file_digest(sibling)
        files.append((index, adapter, file_digest(path), ssl))
    if before != file_digest(manifest):
        raise CorpusError("Manifest changed during fingerprinting")
    return StudyLock(
        origin=origin,
        manifest_sha256=before,
        inputs_sha256=digest(files),
        policy_sha256=digest(policy.model_dump(mode="json")),
        baseline_runtime_sha256=digest(runtime()),
    )


def _values(tp, fp, tn, fn, days):
    return {
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        "false_alerts_per_1000_benign_host_days": 1000 * fp / days if days else None,
    }


def clustered(
    groups: dict[str, list[tuple[HostLabel, bool]]],
    sessions: int,
    *,
    positive_intrusions: int = 0,
    negative_intrusions: int = 0,
) -> Results:
    """Resample independent groups with replacement, retaining every within-group row."""
    ordered = [groups[g] for g in sorted(groups)]
    total = summarize([row for group in ordered for row in group], sessions)
    matrix = total.matrix.model_dump()
    point = _values(**matrix, days=total.benign_host_days)
    samples = defaultdict(list)
    n = len(groups)
    if n >= MIN_GROUPS:
        blocks = []
        for group in ordered:
            summary = summarize(group, 1)
            m = summary.matrix
            blocks.append((m.tp, m.fp, m.tn, m.fn, summary.benign_host_days or 0.0))
        rng = random.Random(SEED)
        for _ in range(DRAWS):
            draw = [blocks[rng.randrange(n)] for _ in range(n)]
            values = _values(*(sum(col) for col in zip(*draw, strict=True)))
            for key, value in values.items():
                if point[key] is not None and value is not None:
                    samples[key].append(value)
    metrics = {}
    for key, value in point.items():
        draws = samples[key]
        interval = None
        if value is None:
            status = "undefined"
        elif n < MIN_GROUPS:
            status = "too_few_groups"
        elif len(draws) < 0.95 * DRAWS:
            status = "insufficient_draws"
        else:
            lo, hi = np.quantile(draws, [0.025, 0.975])
            status = "degenerate" if lo == hi else "ok"
            if status == "ok":
                interval = (float(lo), float(hi))
        metrics[key] = Estimate(
            value=value, interval95=interval, valid_draws=len(draws), status=status
        )
    return Results(
        sessions=sessions,
        groups=n,
        positive_intrusions=positive_intrusions,
        negative_intrusions=negative_intrusions,
        **matrix,
        benign_host_days=total.benign_host_days,
        metrics=metrics,
    )


def run_study(
    manifest: Path, policy: PolicyConfig, lock: StudyLock, *, allow_version_change: bool = False
) -> StudyReport:
    if file_digest(manifest) != lock.manifest_sha256:
        raise CorpusError("Manifest differs from the study lock")
    current = lock_study(manifest, policy)
    expected = (
        lock.model_copy(update={"baseline_runtime_sha256": current.baseline_runtime_sha256})
        if allow_version_change
        else lock
    )
    if current != expected:
        raise CorpusError("Inputs, policy or runtime differ from the study lock")
    engine = OodaTapEngine(policy)
    _, selected = select_sessions(manifest, "development")
    rows = defaultdict(lambda: defaultdict(list))
    sessions = defaultdict(int)
    intrusions = defaultdict(int)
    for index, session, adapter, path in selected:
        report = analyze_session(engine, index, session, adapter, path)
        for host in report.host_verdicts:
            label = session.hosts[host.host_ip]
            rows[adapter][session.group].append((label, host.is_alert))
            if host.verdict in {
                VerdictLevel.AGENTIC_OODA_INTRUSION,
                VerdictLevel.HYBRID_HUMAN_AGENT_INTRUSION,
            }:
                intrusions[adapter, label.expected_alert] += 1
        sessions[adapter] += 1
    if lock_study(manifest, policy) != current:
        raise CorpusError("Inputs changed during analysis")
    return StudyReport(
        lock=lock,
        **runtime(),
        adapters={
            k: clustered(
                rows[k],
                sessions[k],
                positive_intrusions=intrusions[k, True],
                negative_intrusions=intrusions[k, False],
            )
            for k in sorted(rows)
        },
    )


def compare_reports(before: StudyReport, after: StudyReport) -> dict:
    if before.lock != after.lock or before.adapters.keys() != after.adapters.keys():
        raise CorpusError("Incompatible development studies")
    if (
        digest(
            before.model_dump(
                include={"package_version", "source_sha256", "python_version", "dependencies"}
            )
        )
        != before.lock.baseline_runtime_sha256
    ):
        raise CorpusError("First report must match the locked baseline runtime")
    changes = {}
    regression = False
    for name, old in before.adapters.items():
        new = after.adapters[name]

        def coverage(r):
            return r.sessions, r.groups, r.tp + r.fn, r.fp + r.tn, r.benign_host_days

        if coverage(old) != coverage(new):
            raise CorpusError("Incompatible adapter coverage")
        regression |= (
            new.fp > old.fp
            or new.fn > old.fn
            or new.positive_intrusions < old.positive_intrusions
            or new.negative_intrusions > old.negative_intrusions
        )
        changes[name] = {
            key: getattr(new, key) - getattr(old, key)
            for key in ("tp", "fp", "tn", "fn", "positive_intrusions", "negative_intrusions")
        }
    return {
        "baseline_source": before.source_sha256,
        "candidate_source": after.source_sha256,
        "regression": regression,
        "candidate_minus_baseline": changes,
    }
