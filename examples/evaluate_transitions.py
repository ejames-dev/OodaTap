"""Evaluate independently annotated development handoffs, never the reserve."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from oodatap.benchmark.handoffs import HandoffLabel, HandoffMetrics, score_handoffs
from oodatap.benchmark.validation import (
    CorpusError,
    ManifestModel,
    _unique_keys,
    analyze_session,
    select_sessions,
)
from oodatap.detectors.engine import OodaTapEngine
from oodatap.policy import load_policy
from oodatap.schemas import RegimeType

POLICY = Path(__file__).resolve().parents[1] / "policies/default_policy.yaml"
TOLERANCE_S = 5.0
MAX_CLOCK_ERROR_S = 1.0


class Change(ManifestModel):
    timestamp: float = Field(strict=True)
    to_regime: Literal["human_operator", "autonomous_agent"]


class Timeline(ManifestModel):
    start: float = Field(strict=True)
    end: float = Field(strict=True)
    clock_error_s: float = Field(strict=True, ge=0)
    initial: Literal["human_operator", "autonomous_agent"]
    changes: list[Change]

    @model_validator(mode="after")
    def check_order(self) -> Self:
        last, state = self.start, self.initial
        if self.end <= last:
            raise ValueError("Empty observation window")
        for change in self.changes:
            if not last < change.timestamp < self.end or change.to_regime == state:
                raise ValueError("Invalid control transition")
            last, state = change.timestamp, change.to_regime
        return self

    def labels(self) -> list[HandoffLabel]:
        state = RegimeType(self.initial)
        labels = []
        for change in self.changes:
            target = RegimeType(change.to_regime)
            labels.append(
                HandoffLabel(timestamp=change.timestamp, from_regime=state, to_regime=target)
            )
            state = target
        return labels


class Ledger(ManifestModel):
    schema_version: Literal[1]
    split: Literal["development"]
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    sessions: dict[str, dict[str, Timeline]]


def evaluate(manifest: Path, ledger: Path) -> dict:
    data = Ledger.model_validate(json.loads(ledger.read_bytes(), object_pairs_hook=_unique_keys))
    if hashlib.sha256(manifest.read_bytes()).hexdigest() != data.manifest_sha256:
        raise CorpusError("Wrong manifest revision")
    origin, selected = select_sessions(manifest, "development")
    if origin not in {"authorized-lab", "synthetic"}:
        raise CorpusError("Use an authorized lab or synthetic smoke fixture")
    expected = {str(i): set(s.hosts) for i, s, _, _ in selected}
    if {i: set(rows) for i, rows in data.sessions.items()} != expected:
        raise CorpusError("Need one timeline per development host-session")
    timelines = [t for rows in data.sessions.values() for t in rows.values()]
    excluded = sum(t.clock_error_s > MAX_CLOCK_ERROR_S for t in timelines)
    if excluded == len(timelines):
        raise CorpusError("No eligible timelines")
    engine = OodaTapEngine(load_policy(POLICY))
    scores = defaultdict(list)
    for index, session, adapter, path in selected:
        rows = data.sessions[str(index)]
        if all(row.clock_error_s > MAX_CLOCK_ERROR_S for row in rows.values()):
            continue
        report = analyze_session(engine, index, session, adapter, path)
        for host in report.host_verdicts:
            timeline = rows[host.host_ip]
            if timeline.clock_error_s > MAX_CLOCK_ERROR_S:
                continue
            detections = host.scores.kinematics.handoffs
            if any(
                not timeline.start <= d.timestamp < timeline.end
                for d in [*host.actions, *host.tls_bursts, *detections]
            ):
                raise CorpusError("Observation outside annotated window")
            scores[adapter].append(score_handoffs(timeline.labels(), detections, TOLERANCE_S))
    return {
        "origin": origin,
        "split": "development",
        "eligible_host_sessions": len(timelines) - excluded,
        "excluded_clock": excluded,
        "tolerance_s": TOLERANCE_S,
        "max_clock_error_s": MAX_CLOCK_ERROR_S,
        "adapters": {
            name: HandoffMetrics.aggregate(rows).model_dump(exclude={"absolute_errors_s"})
            for name, rows in scores.items()
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("ledger", type=Path)
    args = parser.parse_args()
    try:
        result = evaluate(args.manifest, args.ledger)
    except (OSError, ValueError, RuntimeError, OverflowError):
        parser.error("Invalid study inputs or analysis failure. Private details omitted.")
    print(json.dumps(result, indent=2, allow_nan=False))
