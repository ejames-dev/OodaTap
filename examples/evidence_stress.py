"""Development-only stress checks on generated controls or unmodified approved lab data."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from evidence_study import score
from fallback_study import REFERENCE, count, engines, synthetic_inputs

from oodatap.benchmark.validation import CorpusError, analyze_session, select_sessions
from oodatap.schemas import ActionEvent, DirectionClass, EvidenceQuality

CASES = ("original", "single_target", "missing_response_counts", "unavailable_timing", "combined")


def internal(action):
    return (
        isinstance(action, ActionEvent)
        and action.direction_class == DirectionClass.EAST_WEST_INTERNAL
    )


def projected(events, case):
    """In-memory synthetic projections only. No packets generated from altered events."""
    if case not in CASES:
        raise ValueError("Unknown projection")
    target = next((a.dst_ip for a in events if internal(a)), None)
    result = []
    for event in events:
        if not internal(event):
            result.append(event)
            continue
        update = {}
        if case in {"single_target", "combined"}:
            update["dst_ip"] = target
        if case in {"missing_response_counts", "combined"}:
            update["bytes_in"] = 0
        if case in {"unavailable_timing", "combined"}:
            update["timing_quality"] = EvidenceQuality.UNAVAILABLE
        result.append(event.model_copy(update=update))
    return result


def summarize(rows):
    totals = count(rows)
    for name, total in totals.items():
        total["alerts_lost_vs_baseline"] = sum(r["baseline"] > 0 and r[name] == 0 for r in rows)
        total["intrusions_lost_vs_baseline"] = sum(r["baseline"] == 2 and r[name] < 2 for r in rows)
        if name.startswith("review_") and any(bool(r[name]) != bool(r["baseline"]) for r in rows):
            raise ValueError("Review changed the operational alert set")
    return {"observations": len(rows), "variants": totals}


def synthetic(adapter):
    engine, alternate = engines()
    prior = json.loads(REFERENCE.with_name("evidence-study.json").read_text())[
        f"synthetic_{adapter}"
    ]["0"]
    samples = defaultdict(list)
    for group, primary, events in synthetic_inputs(adapter, engine):
        for case in CASES:
            batch = projected(events, case)
            report = engine.analyze_events(batch, adapter=adapter)
            if [h.host_ip for h in report.host_verdicts] != [primary]:
                raise ValueError("Unexpected synthetic coverage")
            host = report.host_verdicts[0]
            if case in {"single_target", "combined"} and host.unique_internal_targets > 1:
                raise ValueError("Invalid target projection")
            samples[case, group].append(score(host, alternate, Counter()))
    for group, control in prior.items():
        original = samples["original", group]
        if len(original) != control["traces"] or count(original) != control["variants"]:
            raise ValueError("Original synthetic controls did not reproduce")
    return {case: {group: summarize(samples[case, group]) for group in prior} for case in CASES}


def authorized(manifest: Path):
    origin, selected = select_sessions(manifest, "development")
    if origin != "authorized-lab":
        raise CorpusError("Expected an authorized lab")
    if {label.expected_alert for _, s, _, _ in selected for label in s.hosts.values()} != {
        True,
        False,
    }:
        raise CorpusError("Both labels required in development")
    engine, alternate = engines()
    samples = defaultdict(list)
    for index, session, adapter, path in selected:
        report = analyze_session(engine, index, session, adapter, path)
        for host in report.host_verdicts:
            group = "positive" if session.hosts[host.host_ip].expected_alert else "negative"
            scope = ("zero", "one", "multiple")[min(2, host.unique_internal_targets)]
            row = score(host, alternate, Counter())
            samples[adapter, group, "all"].append(row)
            samples[adapter, group, scope].append(row)
            actions = [a for a in host.actions if internal(a)]
            if any(a.bytes_in == 0 for a in actions):
                samples[adapter, group, "zero_response_bytes_present"].append(row)
            if any(a.timing_quality == EvidenceQuality.UNAVAILABLE for a in actions):
                samples[adapter, group, "unavailable_timing_present"].append(row)
    result = {}
    for (adapter, group, scope), rows in samples.items():
        result.setdefault(adapter, {}).setdefault(group, {})[scope] = summarize(rows)
    return {"origin": origin, "split": "development", "adapters": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-development", type=Path)
    args = parser.parse_args()
    if args.authorized_development is not None:
        try:
            result = authorized(args.authorized_development)
        except (OSError, ValueError, RuntimeError, OverflowError):
            parser.error("Cannot evaluate authorized development inputs. Details omitted.")
    else:
        result = {
            "origin": "synthetic",
            "split": "development",
            "adapters": {name: synthetic(name) for name in ("pcap", "zeek")},
        }
    print(json.dumps(result, indent=2))
