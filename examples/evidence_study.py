"""Development-only ordinal fallback confidence experiments. No fitted probabilities."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from cic_monday import CAPTURE_SHA256
from fallback_study import (
    REFERENCE,
    WINDOWS,
    count,
    engines,
    levels,
    monday_events,
    sensor,
    synthetic_inputs,
    windows,
)

from oodatap.schemas import DirectionClass, EvidenceQuality, HostVerdict

DIRECT = {EvidenceQuality.OBSERVED, EvidenceQuality.DERIVED}


def support(host: HostVerdict) -> tuple[str, bool, bool]:
    """Evidence tier, repeated sensitive traffic, multiple sensitive destinations."""
    if host.scores.coupler.coupled_cycle_count:
        return "cycle_present", False, False
    internal = [a for a in host.actions if a.direction_class == DirectionClass.EAST_WEST_INTERNAL]
    timing = EvidenceQuality.summarize(a.timing_quality for a in internal)
    if timing in DIRECT:
        return "direct_timing", False, False
    # Zeek may substitute IP byte totals; this is not proof of application success.
    targets = [a.dst_ip for a in internal if a.is_sensitive_lateral and a.bytes_in and a.bytes_out]
    return timing.value, len(targets) >= 2, len(set(targets)) >= 2


def score(host, alternate, audit):
    base = levels(host, alternate)
    initial, masked = base["baseline"], base["no_fallback"]
    result = dict(
        baseline=initial,
        no_fallback=masked,
        review_repeated=initial,
        review_multi_target=initial,
        repeated=initial,
        multi_target=initial,
    )
    if initial <= masked:
        return result
    tier, repeated, multi = support(host)
    audit["fallback_dependent"] += 1
    audit[tier] += 1
    audit["confidence_ge_080"] += host.confidence >= 0.8
    if tier in {"cycle_present", "direct_timing"}:
        return result
    if not repeated:
        # Do not promote to intrusion; retain any operational alert for manual review.
        result["review_repeated"] = min(initial, 1)
        result["repeated"] = masked
    if not multi:
        audit["review_multi_target"] += 1
        audit["review_confidence_ge_080"] += host.confidence >= 0.8
        result["review_multi_target"] = min(initial, 1)
        result["multi_target"] = masked
    return result


def summarize(rows, reference):
    variants = count(rows)
    if any(variants[key] != reference["variants"][key] for key in ("baseline", "no_fallback")):
        raise ValueError("Prior decision controls did not reproduce")
    return variants


def monday(root, reference):
    engine, alternate = engines()
    events = monday_events(root)
    results = {}
    for seconds in WINDOWS:
        rows = []
        audit = Counter()
        for batch in windows(events, seconds):
            hosts = engine.analyze_events(batch, adapter="zeek").host_verdicts
            if Counter(h.host_ip for h in hosts) != Counter({e.src_ip for e in batch}):
                raise ValueError("Incomplete window coverage")
            rows.extend(score(h, alternate, audit) for h in hosts)
        prior = reference[str(seconds)]
        if len(rows) != prior["active_host_windows"]:
            raise ValueError("Wrong number of active host windows")
        results[seconds] = {
            "active_host_windows": len(rows),
            "audit": dict(audit),
            "variants": summarize(rows, prior),
        }
    return results


def synthetic(adapter, reference):
    engine, alternate = engines()
    samples = defaultdict(list)
    audits = defaultdict(Counter)
    for group, primary, events in synthetic_inputs(adapter, engine):
        if {e.src_ip for e in events} != {primary}:
            raise ValueError("Unexpected trace coverage")
        for seconds in (0, *WINDOWS):
            peak = Counter()
            for batch in windows(events, seconds) if seconds else [events]:
                (host,) = engine.analyze_events(batch, adapter=adapter).host_verdicts
                for name, severity in score(host, alternate, audits[seconds, group]).items():
                    peak[name] = max(peak[name], severity)
            samples[seconds, group].append(dict(peak))
    result = defaultdict(dict)
    for (seconds, group), rows in samples.items():
        prior = reference[str(seconds)][group]
        if len(rows) != prior["traces"]:
            raise ValueError("Unexpected trace count")
        result[seconds][group] = {
            "traces": len(rows),
            "window_audit": dict(audits[seconds, group]),
            "variants": summarize(rows, prior),
        }
    if sum(len(groups) for groups in result.values()) != sum(
        len(groups) for groups in reference.values()
    ):
        raise ValueError("Missing synthetic groups")
    return result


def compare(root):
    reference = json.loads(REFERENCE.with_name("fallback-study.json").read_text())
    return {
        "public_lab_zeek": monday(root, reference["public_lab_zeek"]),
        **{
            f"synthetic_{adapter}": synthetic(adapter, reference[f"synthetic_{adapter}"])
            for adapter in ("zeek", "pcap")
        },
    }


def run(capture):
    with capture.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != CAPTURE_SHA256:
            raise ValueError("Not the pinned Monday capture")
    with TemporaryDirectory() as folder:
        sensor(capture, Path(folder))
        return compare(Path(folder))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    print(json.dumps(run(parser.parse_args().capture), indent=2))
