"""Optional reporting context, computed only after host decisions are final."""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel

from oodatap.detectors.engine import OodaTapEngine
from oodatap.policy import PolicyConfig
from oodatap.schemas import AnalysisReport, DirectionClass, EvidenceQuality, VerdictLevel


class EvidenceNote(BaseModel):
    """Counts and an explanation, not a new severity or confidence estimate."""

    fallback_changed_score: bool
    fallback_changed_verdict: bool
    fallback_changed_alert: bool
    verdict_without_fallback: VerdictLevel
    internal_timing: dict[EvidenceQuality, int]
    internal_zero_response_bytes: int
    sensitive_two_way_actions: int
    sensitive_two_way_targets: int
    coupled_cycles: int
    tls_bursts: int
    explanations: list[str]


EvidenceNotes = dict[str, EvidenceNote]


def annotate_evidence(report: AnalysisReport, policy: PolicyConfig) -> EvidenceNotes:
    """Use the exact analysis policy and fixed evidence; never rescore raw telemetry."""
    comparison = policy.model_copy(deep=True)
    # Disable the low-turn boost only in decide_host, not in feature extraction.
    comparison.scoring.min_turns_for_sawtooth = 0
    engine = OodaTapEngine(comparison)
    notes = {}
    for host in report.host_verdicts:
        scores = host.scores
        other = engine.decide_host(
            host.host_ip,
            host.tls_bursts,
            host.actions,
            scores.sawtooth,
            scores.coupler,
            scores.kinematics,
        )
        internal = [
            a for a in host.actions if a.direction_class == DirectionClass.EAST_WEST_INTERNAL
        ]
        timing = Counter(a.timing_quality for a in internal)
        zero = sum(a.bytes_in == 0 for a in internal)
        targets = [
            a.dst_ip for a in internal if a.is_sensitive_lateral and a.bytes_in and a.bytes_out
        ]
        cycles = scores.coupler.coupled_cycle_count
        lines = []
        if other.verdict != host.verdict:
            impact = (
                "Alert status changed"
                if other.is_alert != host.is_alert
                else "Alert status unchanged"
            )
            lines.append(
                f"Kinematic fallback changed the verdict from {other.verdict.value}. {impact}."
            )
        elif other.scores.composite != scores.composite:
            lines.append("Kinematic fallback raised the composite but not the verdict.")
        if not host.tls_bursts:
            lines.append("No TLS bursts in this input; visibility may be incomplete.")
        if internal:
            lines.append(
                f"Internal timing: {timing[EvidenceQuality.ESTIMATED]} estimated, "
                f"{timing[EvidenceQuality.UNAVAILABLE]} unavailable out of {len(internal)}."
            )
        if zero:
            lines.append(
                f"Internal actions with zero response bytes: {zero}. Counts may be missing."
            )
        if host.is_alert and not cycles:
            lines.append(
                "No coupled cycle observed. Check sensor coverage before interpreting this alert."
            )
        lines.append(
            f"Coupled cycles: {cycles}. Sensitive actions with bytes both ways: "
            f"{len(targets)} across {len(set(targets))} internal targets."
        )
        notes[host.host_ip] = EvidenceNote(
            fallback_changed_score=other.scores.composite != scores.composite,
            fallback_changed_verdict=other.verdict != host.verdict,
            fallback_changed_alert=other.is_alert != host.is_alert,
            verdict_without_fallback=other.verdict,
            internal_timing=dict(timing),
            internal_zero_response_bytes=zero,
            sensitive_two_way_actions=len(targets),
            sensitive_two_way_targets=len(set(targets)),
            coupled_cycles=cycles,
            tls_bursts=len(host.tls_bursts),
            explanations=lines,
        )
    return notes
