"""Paired, development-only evidence ablations. Never change live policy or inputs."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from statistics import mean

from pydantic import BaseModel

from oodatap.benchmark.generator import SCENARIO_CLASSES, generate_scenario
from oodatap.benchmark.validation import (
    AdapterMetrics,
    HostLabel,
    Origin,
    analyze_session,
    select_sessions,
    summarize,
)
from oodatap.detectors.engine import OodaTapEngine
from oodatap.policy import PolicyConfig
from oodatap.schemas import CouplerEvidence, HostVerdict, KinematicsEvidence, SawtoothEvidence


class Comparison(BaseModel):
    metrics: AdapterMetrics
    mean_composite: float
    alerts_added: int
    alerts_removed: int
    verdict_changes: dict[str, int]


class Study(BaseModel):
    origin: Origin
    split: str = "development"
    seeds_per_class: int | None
    adapters: dict[str, dict[str, Comparison]]


def variants(engine: OodaTapEngine, host: HostVerdict) -> Iterator[tuple[str, HostVerdict]]:
    """Reapply the same decision rules to the same host, dropping one component at a time."""
    yield "baseline", host
    scores = host.scores
    # Preserve observed turn coverage: masking a signal must not invent missing TLS.
    for name, replacement in (
        ("sawtooth", SawtoothEvidence(score=0, turn_count=scores.sawtooth.turn_count)),
        ("coupler", CouplerEvidence(score=0)),
        ("kinematics", KinematicsEvidence(score=0)),
        ("dev_suppression", None),
    ):
        evidence = (
            scores.model_copy(update={name: replacement}) if replacement is not None else scores
        )
        yield (
            f"without_{name}",
            engine.decide_host(
                host.host_ip,
                host.tls_bursts,
                host.actions,
                evidence.sawtooth,
                evidence.coupler,
                evidence.kinematics,
                apply_dev_suppression=name != "dev_suppression",
            ),
        )


def _synthetic(engine: OodaTapEngine, seeds: int):
    # Same class order and base seed as `benchmark --base-seed 100`.
    for index, category in enumerate(SCENARIO_CLASSES):
        for offset in range(seeds):
            scenario = generate_scenario(
                category, seed=100 + index * 100 + offset, policy=engine.policy
            )
            report = engine.analyze_events(scenario.events, adapter="synthetic")
            yield (
                "synthetic",
                {scenario.primary_host: HostLabel(expected_alert=scenario.expected_alert)},
                report,
            )


def run_ablation(
    manifest: Path | None = None, *, seeds: int = 15, policy: PolicyConfig | None = None
) -> Study:
    engine = OodaTapEngine(policy=policy)
    if manifest is None:
        if not 1 <= seeds <= 50:
            raise ValueError("Use 1 to 50 seeds per class")
        origin = "synthetic"
        inputs = _synthetic(engine, seeds)
    else:
        origin, selected = select_sessions(manifest, "development")
        inputs = (
            (adapter, session.hosts, analyze_session(engine, i, session, adapter, path))
            for i, session, adapter, path in selected
        )

    # Retain only aggregate inputs, not host identifiers, events, or paths.
    sessions: Counter[str] = Counter()
    rows = defaultdict(list)
    scores = defaultdict(list)
    added, removed = Counter(), Counter()
    changes = defaultdict(Counter)
    for adapter, labels, report in inputs:
        sessions[adapter] += 1
        for host in report.host_verdicts:
            for name, result in variants(engine, host):
                key = (adapter, name)
                rows[key].append((labels[host.host_ip], result.is_alert))
                scores[key].append(result.scores.composite)
                added[key] += result.is_alert and not host.is_alert
                removed[key] += host.is_alert and not result.is_alert
                if host.verdict != result.verdict:
                    changes[key][f"{host.verdict.value} -> {result.verdict.value}"] += 1
    adapters = defaultdict(dict)
    for key, observations in rows.items():
        adapter, name = key
        adapters[adapter][name] = Comparison(
            metrics=summarize(observations, sessions[adapter]),
            mean_composite=round(mean(scores[key]), 5),
            alerts_added=added[key],
            alerts_removed=removed[key],
            verdict_changes=changes[key],
        )
    return Study(
        origin=origin, seeds_per_class=seeds if manifest is None else None, adapters=adapters
    )
