"""Offline, development-only paired replay. Never accepts arbitrary or held-out captures."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from collections import Counter
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory

from oodatap.benchmark.generator import SCENARIO_CLASSES, generate_scenario
from oodatap.benchmark.handoffs import score_handoffs
from oodatap.benchmark.iot23 import SCENARIOS
from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.base import load_events
from oodatap.ingest.jsonl import write_jsonl
from oodatap.ingest.pcap import write_pcap_from_events
from oodatap.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies/default_policy.yaml"
# SHA-256 of uncompressed publisher inputs. Echo ends in an incomplete record.
PUBLIC = {
    4: ("hue.pcap", "3fb775c0391b6ad313a3f7845e634a277b07c3f6377346c2486ba63e1c22e90c"),
    5: ("echo.pcap", "f6c2a4808a3fc3d7c01ae7656f1b341a1c7338bcd4d5a371f96280035efcbf79"),
}


def verify(path, digest):
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != digest:
            raise ValueError("Input differs from the pinned development data")


def public_case(folder, number, work):
    spec = next(s for s in SCENARIOS if s.number == number and s.split == "development")
    labels = folder / f"{number}.log"
    verify(labels, spec.digest)
    hosts = {}
    for row in labels.read_text(encoding="utf-8").splitlines():
        if row and not row.startswith("#"):
            values = row.split()
            if values[-2].lower() != "benign":
                raise ValueError("Unexpected published flow label")
            hosts[str(ip_address(values[2]))] = False
    filename, digest = PUBLIC[number]
    source = folder / filename
    verify(source, digest)
    if number == 5:
        clean = work / "complete.pcap"
        with source.open("rb") as src, clean.open("wb") as dst:
            remaining = source.stat().st_size - 156
            while remaining:
                chunk = src.read(min(remaining, 2**20))
                if not chunk:
                    raise ValueError("Short capture")
                dst.write(chunk)
                remaining -= len(chunk)
        verify(clean, "f7867a836e416d6914aa56ddf6d75abe05453c7aa03851d108678e4c2688cca7")
        source = clean
    return source, hosts


def compare_events(reference, candidate, tolerance):
    """Require equal ordering and fields, allowing only timestamp rounding."""
    maximum = 0.0
    for left, right in zip(reference, candidate, strict=True):
        a, b = left.model_dump(), right.model_dump()
        for key in ("timestamp", "end_ts", "uplink_end_ts", "downlink_start_ts", "downlink_end_ts"):
            if key in a and key in b:
                maximum = max(maximum, abs(a.pop(key) - b.pop(key)))
        if a != b or maximum > tolerance:
            raise ValueError("Normalized observations differ beyond timestamp tolerance")
    return maximum


def replay(work, source, config, engine, drift):
    def run(*args):
        subprocess.run(args, cwd=work, check=True, timeout=180, stdout=subprocess.DEVNULL)

    run("editcap", "-F", "pcapng", source, "copy.pcapng")
    run("zeek", "-C", "-r", source, "LogAscii::use_json=T")
    run(
        "suricata",
        "--disable-detection",
        "-k",
        "none",
        "--set",
        "stream.midstream=true",
        "--set",
        "unix-command.enabled=no",
        "--runmode",
        "single",
        "-c",
        config,
        "-r",
        source,
        "-l",
        work,
    )
    views = {}
    for adapter, path in [
        ("pcap", source),
        ("pcapng", work / "copy.pcapng"),
        ("jsonl", work / "events.jsonl"),
        ("zeek", work / "conn.log"),
        ("zeek_conn_only", work / "conn.log"),
        ("suricata", work / "eve.json"),
    ]:
        if adapter == "zeek_conn_only":
            # Explicitly bypass ssl.log auto-discovery for the sidecar control.
            _, events = load_events(path, fmt="zeek", policy=engine.policy, ssl_log=path)
        else:
            _, events = load_events(path, fmt=adapter, policy=engine.policy)
        if adapter == "pcap":
            write_jsonl(events, work / "events.jsonl")
            reference = events
        elif adapter in ("pcapng", "jsonl"):
            delta = compare_events(reference, events, 1e-6 if adapter == "pcapng" else 0)
            drift[adapter] = max(drift.get(adapter, 0), delta)
        report = engine.analyze_events(events, adapter=adapter)
        hosts = {str(ip_address(h.host_ip)): h for h in report.host_verdicts}
        if len(hosts) != len(report.host_verdicts):
            raise ValueError("Ambiguous IP representation")
        views[adapter] = hosts
    return views


def accumulate(totals, labels, views, transitions=None):
    """Keep coverage visible. Never score missing hosts as negatives or extras as labeled."""
    common = set(labels).intersection(*(set(view) for view in views.values()))
    for name, hosts in views.items():
        counts = totals.setdefault(name, Counter())
        counts["unlabeled_alerts"] += 0
        counts["labeled"] += len(labels)
        counts["missing"] += len(labels.keys() - hosts.keys())
        counts["extra"] += len(hosts.keys() - labels.keys())
        counts["common"] += len(common)
        for ip, host in hosts.items():
            if ip not in labels:
                counts["unlabeled_alerts"] += int(host.is_alert)
                continue
            outcome = (
                ("tp" if host.is_alert else "fn")
                if labels[ip]
                else ("fp" if host.is_alert else "tn")
            )
            counts["observed_" + outcome] += 1
            if ip not in common:
                continue
            ref = views["pcap"][ip]
            counts["paired_" + outcome] += 1
            counts[host.verdict.value] += 1
            if host.verdict != ref.verdict:
                counts[f"{ref.verdict.value} -> {host.verdict.value}"] += 1
            counts["same_verdict"] += int(host.verdict == ref.verdict)
            counts["same_alert"] += int(host.is_alert == ref.is_alert)
            counts["absolute_score_difference_sum"] += abs(
                host.scores.composite - ref.scores.composite
            )
            counts["tls_bursts"] += len(host.tls_bursts)
            counts["with_sni"] += sum(bool(b.sni) for b in host.tls_bursts)
            counts["actions"] += len(host.actions)
            counts["handoffs"] += len(host.scores.kinematics.handoffs)
            if transitions is not None:
                timing = score_handoffs(transitions, host.scores.kinematics.handoffs, 5.0)
                counts["labeled_handoffs"] += timing.expected
                counts["matched_handoffs_5s"] += timing.matched
                counts["wrong_direction"] += timing.wrong_direction
                counts["timing_error_sum"] += sum(timing.absolute_errors_s)


def study(config, public=None, seeds=15):
    engine = OodaTapEngine(load_policy(POLICY))
    totals = {}
    drift = {}
    cases = (
        list(PUBLIC)
        if public
        else [(i, c, n) for i, c in enumerate(SCENARIO_CLASSES) for n in range(seeds)]
    )
    for case in cases:
        with TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            if public:
                source, labels = public_case(public.resolve(), case, work)
            else:
                i, category, n = case
                sc = generate_scenario(category, seed=100 + i * 100 + n, policy=engine.policy)
                source = write_pcap_from_events(sc.events, work / "input.pcap")
                labels = {sc.primary_host: sc.expected_alert}
            views = replay(work, source, config.resolve(), engine, drift)
            accumulate(totals, labels, views, None if public else sc.handoff_labels)
    for counts in totals.values():
        if "timing_error_sum" in counts:
            total = counts.pop("timing_error_sum")
            n = counts["matched_handoffs_5s"]
            counts["matched_handoff_mae_s"] = round(total / n, 4) if n else None
        error = counts.pop("absolute_score_difference_sum", 0)
        counts["mean_absolute_score_difference"] = (
            round(error / counts["common"], 5) if counts["common"] else None
        )
        for prefix in ["observed", "paired"]:
            for outcome in ("tp", "tn", "fp", "fn"):
                counts.setdefault(f"{prefix}_{outcome}", 0)
    return {
        "cohort": "iot23-development" if public else "synthetic",
        "captures": len(cases),
        "policy_sha256": hashlib.sha256(POLICY.read_bytes()).hexdigest(),
        "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        "max_timestamp_drift_s": drift,
        "views": totals,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="Suricata configuration")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--public", type=Path, help="Directory with pinned public development files")
    group.add_argument("--seeds", type=int, default=15, choices=range(1, 51))
    args = parser.parse_args()
    print(json.dumps(study(args.config, args.public, args.seeds), indent=2))
