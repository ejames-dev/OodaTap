"""Paired development decision experiments; no scoring of independent reserves."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from cic_monday import CAPTURE_SHA256, INSIDERS, POLICY

from oodatap.benchmark.generator import SCENARIO_CLASSES, generate_scenario
from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.pcap import read_pcap, write_pcap_from_events
from oodatap.ingest.zeek import read_zeek_logs
from oodatap.policy import load_policy
from oodatap.schemas import HostVerdict, VerdictLevel

WINDOWS = (300, 900, 1800)
INTRUSIONS = {VerdictLevel.AGENTIC_OODA_INTRUSION, VerdictLevel.HYBRID_HUMAN_AGENT_INTRUSION}
REFERENCE = Path(__file__).resolve().parents[1] / "docs/results/cic-monday.json"


def engines():
    policy = load_policy(POLICY)
    alternate = policy.model_copy(deep=True)
    # Only used at the final decision step, never during feature extraction.
    alternate.scoring.min_turns_for_sawtooth = 0
    return OodaTapEngine(policy), OodaTapEngine(alternate)


def levels(host: HostVerdict, alternate: OodaTapEngine) -> dict[str, int]:
    """0: no operational alert, 1: suspicious, 2: intrusion. Do not mutate evidence."""
    s = host.scores
    masked = alternate.decide_host(
        host.host_ip, host.tls_bursts, host.actions, s.sawtooth, s.coupler, s.kinematics
    )
    cycles = s.coupler.coupled_cycle_count
    outcomes = {}
    for name, verdict in (("baseline", host), ("no_fallback", masked)):
        severity = int(verdict.is_alert) + int(verdict.verdict in INTRUSIONS)
        outcomes[name] = severity
        outcomes[name + "_intrusion_cycle"] = severity if cycles else min(severity, 1)
        outcomes[name + "_alert_cycle"] = severity if cycles else 0
    return outcomes


def windows(events, seconds):
    batches = defaultdict(list)
    for event in events:
        batches[int(event.timestamp // seconds)].append(event)
    return batches.values()


def count(rows):
    if not rows:
        raise ValueError("Empty cohort")
    return {
        key: {
            "alerts": sum(row[key] > 0 for row in rows),
            "intrusions": sum(row[key] == 2 for row in rows),
        }
        for key in rows[0]
    }


def monday_events(root: Path):
    reference = json.loads(REFERENCE.read_text())["primary"]
    if (
        not (root / "ssl.log").is_file()
        or hashlib.sha256(POLICY.read_bytes()).hexdigest() != reference["policy_sha256"]
    ):
        raise ValueError("Missing SSL data or different policy")
    engine, _ = engines()
    events = read_zeek_logs(root / "conn.log", policy=engine.policy)
    selected = [e for e in events if e.src_ip in INSIDERS]
    if (
        len(events) != reference["connections"]
        or len(selected) != reference["included_actions"] + reference["included_tls_bursts"]
        or {e.src_ip for e in selected} != INSIDERS
    ):
        raise ValueError("Monday coverage mismatch")
    return selected


def public(root: Path):
    reference = json.loads(REFERENCE.read_text())["primary"]
    selected = monday_events(root)
    engine, alternate = engines()
    results = {}
    for seconds in WINDOWS:
        rows = []
        verdicts = Counter()
        batches = windows(selected, seconds)
        for batch in batches:
            hosts = engine.analyze_events(batch, adapter="zeek").host_verdicts
            if Counter(h.host_ip for h in hosts) != Counter({e.src_ip for e in batch}):
                raise ValueError("Incomplete host coverage")
            for host in hosts:
                verdicts[host.verdict.value] += 1
                rows.append(levels(host, alternate))
        if seconds == 300 and dict(verdicts) != reference["verdicts"]:
            raise ValueError("Five-minute baseline did not reproduce")
        results[seconds] = {
            "active_windows": len(batches),
            "active_host_windows": len(rows),
            "variants": count(rows),
        }
    return results


def trace(events, primary, seconds, engine, alternate, adapter):
    """A trace is positive if any of its windows alerts. No window-level positive labels."""
    if {event.src_ip for event in events} != {primary}:
        raise ValueError("Unexpected synthetic coverage")
    peak = Counter()
    for batch in windows(events, seconds) if seconds else [events]:
        (host,) = engine.analyze_events(batch, adapter=adapter).host_verdicts
        for key, value in levels(host, alternate).items():
            peak[key] = max(peak[key], value)
    return dict(peak)


def sensor(source, root):
    subprocess.run(
        ["zeek", "-C", "-r", str(source.resolve()), "LogAscii::use_json=T"], cwd=root, check=True
    )


def synthetic_inputs(adapter, engine):
    for index, category in enumerate(SCENARIO_CLASSES):
        for offset in range(15):
            sc = generate_scenario(category, seed=100 + 100 * index + offset, policy=engine.policy)
            with TemporaryDirectory() as directory:
                root = Path(directory)
                source = write_pcap_from_events(sc.events, root / "input.pcap")
                if adapter == "zeek":
                    sensor(source, root)
                    events = read_zeek_logs(root / "conn.log", policy=engine.policy)
                elif adapter == "pcap":
                    events = read_pcap(source, policy=engine.policy)
                else:
                    raise ValueError("Invalid adapter")
            yield category if sc.expected_alert else "negative", sc.primary_host, events


def synthetic(adapter):
    engine, alternate = engines()
    rows = defaultdict(lambda: defaultdict(list))
    for group, primary, events in synthetic_inputs(adapter, engine):
        for seconds in (0, *WINDOWS):
            rows[seconds][group].append(trace(events, primary, seconds, engine, alternate, adapter))
    return {
        seconds: {
            group: {"traces": len(samples), "variants": count(samples)}
            for group, samples in groups.items()
        }
        for seconds, groups in rows.items()
    }


def run(capture: Path):
    with capture.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != CAPTURE_SHA256:
            raise ValueError("Not the pinned Monday capture")
    with TemporaryDirectory() as folder:
        sensor(capture, Path(folder))
        monday = public(Path(folder))
    return {
        "public_lab_zeek": monday,
        "synthetic_zeek": synthetic("zeek"),
        "synthetic_pcap": synthetic("pcap"),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    print(json.dumps(run(parser.parse_args().capture), indent=2))
