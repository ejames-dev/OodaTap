"""Preflight an enterprise study manifest. Never load telemetry or produce verdicts."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath

from oodatap.benchmark.validation import CorpusError, Manifest, _unique_keys


def check_plan(raw: bytes) -> dict:
    """Check planned splits and denominators, not actual files, authorization or labels."""
    plan = Manifest.model_validate(json.loads(raw, object_pairs_hook=_unique_keys))
    if plan.origin not in {"consented", "authorized-lab"}:
        raise CorpusError("Use an independent consented or authorized-lab manifest")
    sources = set()
    groups = {}
    adapters = plan.sessions[0].sources.keys()
    for session in plan.sessions:
        if groups.setdefault(session.group, session.split) != session.split:
            raise CorpusError("A related group crosses the split boundary")
        if session.sources.keys() != adapters:
            raise CorpusError("Use the same adapter set throughout this study")
        for path in session.sources.values():
            # Conservative lexical comparison, including Windows aliases on Linux.
            key = PureWindowsPath(path.as_posix())
            if key.anchor or not key.parts or ".." in key.parts or key in sources:
                raise CorpusError("Each source needs a unique path below the corpus root")
            sources.add(key)
    if len({s.workload is None for s in plan.sessions}) > 1:
        raise CorpusError("Categorize all sessions or none")

    counts = {}
    for split in ("development", "held-out"):
        sessions = [s for s in plan.sessions if s.split == split]
        if not sessions:
            raise CorpusError("Both development and held-out groups are required")
        labels = [label for s in sessions for label in s.hosts.values()]
        negatives = [label for label in labels if not label.expected_alert]
        if not negatives or any(label.monitored_seconds is None for label in negatives):
            raise CorpusError("Require measured coverage for benign controls in each split")
        positives = len(labels) - len(negatives)
        if plan.origin == "consented":
            if positives or any(s.workload is None for s in sessions):
                raise CorpusError("The employee study requires categorized benign sessions only")
        elif not positives:
            raise CorpusError(
                "The authorized lab requires positive and negative controls per split"
            )
        counts[split] = {"groups": len({s.group for s in sessions}), "sessions": len(sessions)}
    if {s.workload for s in plan.sessions if s.split == "development"} != {
        s.workload for s in plan.sessions if s.split == "held-out"
    }:
        raise CorpusError("Workload categories differ between splits")
    return {
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "origin": plan.origin,
        "adapters": sorted(adapters),
        "splits": counts,
        "scope": "manifest only; no telemetry, approval or study freeze verified",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        summary = check_plan(args.manifest.read_bytes())
    except CorpusError as exc:
        parser.error(str(exc))
    except (OSError, ValueError):
        parser.error("Cannot read a valid manifest. Input details omitted for privacy.")
    print(json.dumps(summary, indent=2))
