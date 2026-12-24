"""Reproduce the public CICIDS2017 Monday development study with offline Zeek."""

import argparse
import hashlib
import json
import math
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from oodatap.detectors.engine import OodaTapEngine
from oodatap.ingest.zeek import read_zeek_logs
from oodatap.policy import load_policy

POLICY = Path(__file__).resolve().parents[1] / "policies/default_policy.yaml"
CAPTURE_SHA256 = "f6eac599358f216b074338813a1cf7be3cc4e91d116e13efc0dc71f2cca11972"
# UNB's twelve victim-network machines, internal addresses only. No public aliases.
INSIDERS = {f"192.168.10.{n}" for n in (50, 51, 19, 17, 16, 12, 9, 5, 8, 14, 15, 25)}
WINDOW = 300


def summarize_logs(root: Path, *, enriched: bool = True) -> dict:
    conn = root / "conn.log"
    if not (root / "ssl.log").is_file():
        raise ValueError("Expected a paired SSL log")
    policy = load_policy(POLICY)
    engine = OodaTapEngine(policy)
    counts = Counter()
    windows = defaultdict(list)
    with conn.open(encoding="utf-8") as lines:
        for line in lines:
            record = json.loads(line)
            if (
                not record["id.orig_h"]
                or not record["id.resp_h"]
                or not math.isfinite(record["ts"])
            ):
                raise ValueError("Incomplete Zeek record")
            counts[record["id.orig_h"]] += 1
    events = read_zeek_logs(conn, ssl_log_path=None if enriched else conn, policy=policy)
    if Counter(e.src_ip for e in events) != counts:
        raise ValueError("Unexpected adapter coverage")
    for event in events:
        if event.src_ip in INSIDERS:
            windows[int(event.timestamp // WINDOW)].append(event)
    if not windows:
        raise ValueError("No listed internal originators")
    verdicts = Counter()
    alerted = set()
    alerts = handoffs = actions = tls = below_threshold = no_cycles = 0
    max_score = 0.0
    intrusion = Counter()
    for batch in windows.values():
        report = engine.analyze_events(batch, adapter="zeek")
        if Counter(h.host_ip for h in report.host_verdicts) != Counter({e.src_ip for e in batch}):
            raise ValueError("Incomplete window coverage")
        for host in report.host_verdicts:
            verdicts[host.verdict.value] += 1
            max_score = max(max_score, host.scores.composite)
            actions += len(host.actions)
            tls += len(host.tls_bursts)
            handoffs += len(host.scores.kinematics.handoffs)
            if host.is_alert:
                alerts += 1
                alerted.add(host.host_ip)
                scores = host.scores
                weights = policy.scoring.weights
                weighted = (
                    weights.sawtooth * scores.sawtooth.score
                    + weights.coupler * scores.coupler.score
                    + weights.kinematics * scores.kinematics.score
                )
                below_threshold += round(weighted, 4) < policy.scoring.suspicious_threshold
                no_cycles += scores.coupler.coupled_cycle_count == 0
                if host.verdict.value.endswith("_intrusion"):
                    intrusion["total"] += 1
                    intrusion["below_intrusion_threshold_before_fallback"] += (
                        round(weighted, 4) < policy.scoring.alert_threshold
                    )
                    intrusion["without_coupled_cycles"] += scores.coupler.coupled_cycle_count == 0
                    intrusion["multiple_internal_targets"] += host.unique_internal_targets >= 2
                    intrusion["sensitive_actions_present"] += host.sensitive_lateral_actions > 0
                    intrusion["coupler_at_least_055"] += scores.coupler.score >= 0.55
    return {
        "origin": "public-lab",
        "split": "development",
        "adapter": "zeek-conn-ssl" if enriched else "zeek-conn",
        "intrusion_windows": dict(intrusion),
        "policy_sha256": hashlib.sha256(POLICY.read_bytes()).hexdigest(),
        "window_seconds": WINDOW,
        "active_windows": len(windows),
        "listed_hosts": len(INSIDERS),
        "observed_listed_hosts": len(INSIDERS.intersection(counts)),
        "unlisted_originators": len(counts.keys() - INSIDERS),
        "excluded_connections": sum(counts[h] for h in counts.keys() - INSIDERS),
        "connections": len(events),
        "included_actions": actions,
        "included_tls_bursts": tls,
        "active_host_windows": verdicts.total(),
        "verdicts": dict(sorted(verdicts.items())),
        "false_alerts": alerts,
        "true_negatives": verdicts.total() - alerts,
        "distinct_alerting_hosts": len(alerted),
        "alerts_below_threshold_before_fallback": below_threshold,
        "alerts_without_coupled_cycles": no_cycles,
        "max_composite": max_score,
        "detected_handoffs_unlabeled": handoffs,
        "benign_host_days": None,
        "false_alerts_per_1000_benign_host_days": None,
    }


def replay(capture: Path) -> dict:
    with capture.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != CAPTURE_SHA256:
            raise ValueError("Not the pinned Monday capture")
    with TemporaryDirectory() as directory:
        subprocess.run(
            ["zeek", "-C", "-r", str(capture.resolve()), "LogAscii::use_json=T"],
            cwd=directory,
            check=True,
        )
        return compare_views(Path(directory))


def compare_views(root: Path) -> dict:
    return {
        "capture_sha256": CAPTURE_SHA256,
        "primary": summarize_logs(root),
        "exploratory_control": summarize_logs(root, enriched=False),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    print(json.dumps(replay(parser.parse_args().capture), indent=2))
