"""Prepare a single-workstation development manifest from reviewed metadata only."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

from oodatap.benchmark.validation import CorpusError, Manifest, ManifestModel, _unique_keys

# One person and workstation, one group. No raw captures or arbitrary source paths.
SECONDS = 600
WORKLOADS = ("workstation", "coding-agent", "build-install")
SOURCE = "10.0.0.1"  # local pseudonym assigned by the data custodian
SessionID = Annotated[str, Field(pattern=r"^w[0-9]{3}$")]
Label = Literal["pending", "benign", "uncertain", "out-of-scope"]


class Window(ManifestModel):
    workload: Literal["workstation", "coding-agent", "build-install"]
    start_offset_s: Annotated[int, Field(strict=True, ge=0)]
    monitored_seconds: Annotated[int, Field(strict=True, ge=0, le=SECONDS)]
    observation: Literal["pending", "active", "silent", "outage", "excluded"]


class Ledger(ManifestModel):
    schema_version: Literal[1]
    coverage_scope: Literal["task-only", "whole-host"]
    windows: dict[SessionID, Window] = Field(min_length=1)


class Review(ManifestModel):
    schema_version: Literal[1]
    ledger_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    labels: dict[SessionID, Label]


def template() -> dict:
    return {
        "schema_version": 1,
        "coverage_scope": "task-only",
        "windows": {
            f"w{i + 1:03d}": {
                "workload": workload,
                "start_offset_s": i * SECONDS,
                "monitored_seconds": 0,
                "observation": "pending",
            }
            for i, workload in enumerate(WORKLOADS)
        },
    }


def parse_ledger(raw: bytes) -> Ledger:
    ledger = Ledger.model_validate(json.loads(raw, object_pairs_hook=_unique_keys))
    end = 0
    for window in sorted(ledger.windows.values(), key=lambda w: w.start_offset_s):
        if window.start_offset_s < end:
            raise CorpusError("Planned windows overlap")
        end = window.start_offset_s + SECONDS
        if window.observation == "pending":
            raise CorpusError("Complete the observation ledger first")
        if window.observation in {"active", "silent"} and window.monitored_seconds != SECONDS:
            raise CorpusError("Partial windows must be recorded as outages or exclusions")
        if window.observation == "outage" and window.monitored_seconds == SECONDS:
            raise CorpusError("Outage must reflect missing coverage")
    return ledger


def blank_review(raw: bytes) -> Review:
    ledger = parse_ledger(raw)
    return Review(
        schema_version=1,
        ledger_sha256=hashlib.sha256(raw).hexdigest(),
        labels={key: "pending" for key in ledger.windows},
    )


def prepare(raw: bytes, first: bytes, second: bytes) -> tuple[dict, Manifest | None]:
    ledger = parse_ledger(raw)
    reviews = [
        Review.model_validate(json.loads(data, object_pairs_hook=_unique_keys))
        for data in (first, second)
    ]
    for review in reviews:
        if (
            review.ledger_sha256 != hashlib.sha256(raw).hexdigest()
            or review.labels.keys() != ledger.windows.keys()
        ):
            raise CorpusError("Review does not match the complete ledger revision")
        if "pending" in review.labels.values():
            raise CorpusError("Incomplete review")
    exclusions = Counter()
    workloads = Counter()
    sessions = []
    for key, w in sorted(ledger.windows.items()):
        left, right = (review.labels[key] for review in reviews)
        if w.observation != "active":
            exclusions[w.observation] += 1
        elif left != right:
            exclusions["disagreement"] += 1
        elif left != "benign":
            exclusions[left] += 1
        else:
            workloads[w.workload] += 1
            sessions.append(
                {
                    "group": "single-workstation",
                    "split": "development",
                    "workload": w.workload,
                    "sources": {"jsonl": f"{key}/events.jsonl"},
                    "hosts": {
                        SOURCE: {
                            "expected_alert": False,
                            "monitored_seconds": w.monitored_seconds
                            if ledger.coverage_scope == "whole-host"
                            else None,
                        }
                    },
                }
            )
    summary = {
        "planned_windows": len(ledger.windows),
        "included_windows": len(sessions),
        "coverage_scope": ledger.coverage_scope,
        "included_seconds": len(sessions) * SECONDS,
        "benign_host_seconds": len(sessions) * SECONDS
        if ledger.coverage_scope == "whole-host"
        else None,
        "included_by_workload": dict(workloads),
        "exclusions": dict(sorted(exclusions.items())),
        "missing_workloads": sorted(set(WORKLOADS) - workloads.keys()),
        "scope": "metadata only; no authorization, reviewer independence or telemetry verified",
    }
    manifest = (
        Manifest.model_validate({"schema_version": 1, "origin": "consented", "sessions": sessions})
        if sessions and not summary["missing_workloads"]
        else None
    )
    return summary, manifest


def write_new(path: Path, payload: str) -> None:
    with path.open("x", encoding="utf-8") as stream:
        stream.write(payload + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("template", help="Write a blank coverage ledger.")
    plan.add_argument("output", type=Path)
    review = commands.add_parser(
        "review", help="Write an unfilled review sheet for a finished ledger."
    )
    review.add_argument("ledger", type=Path)
    review.add_argument("output", type=Path)
    check = commands.add_parser(
        "check", help="Reconcile two reviews without reading source telemetry."
    )
    check.add_argument("ledger", type=Path)
    check.add_argument("first", type=Path)
    check.add_argument("second", type=Path)
    check.add_argument(
        "--manifest", type=Path, help="Optional new manifest in the private corpus root."
    )
    args = parser.parse_args()
    try:
        if args.command == "template":
            write_new(args.output, json.dumps(template(), indent=2))
        elif args.command == "review":
            write_new(args.output, blank_review(args.ledger.read_bytes()).model_dump_json(indent=2))
        else:
            if args.first.samefile(args.second):
                raise CorpusError("Use separate review sheets")
            summary, manifest = prepare(
                args.ledger.read_bytes(), args.first.read_bytes(), args.second.read_bytes()
            )
            print(json.dumps(summary, indent=2))
            if args.manifest is not None:
                if manifest is None:
                    raise CorpusError("No manifest: required workload coverage is incomplete")
                write_new(args.manifest, manifest.model_dump_json(indent=2, exclude_none=True))
    except CorpusError as exc:
        parser.error(str(exc))
    except (OSError, ValueError, OverflowError):
        parser.error("Check private metadata and choose new output files. Input details omitted.")


if __name__ == "__main__":
    main()
