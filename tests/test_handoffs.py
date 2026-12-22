"""Transition scoring is independent of detection and trace-level classification."""

import pytest

from oodatap.benchmark.generator import generate_scenario
from oodatap.benchmark.handoffs import HandoffLabel, HandoffMetrics, score_handoffs
from oodatap.schemas import HandoffEvent, RegimeType

AGENT, HUMAN = RegimeType.AUTONOMOUS_AGENT, RegimeType.HUMAN_OPERATOR


def label(t: float) -> HandoffLabel:
    return HandoffLabel(timestamp=t, from_regime=AGENT, to_regime=HUMAN)


def detected(t: float, reverse: bool = False) -> HandoffEvent:
    return HandoffEvent(
        timestamp=t,
        from_regime=HUMAN if reverse else AGENT,
        to_regime=AGENT if reverse else HUMAN,
        confidence=1,
        rationale="fixture",
    )


def test_labels_are_first_events_of_new_phases() -> None:
    trace = generate_scenario("hybrid_human_agent_intrusion")
    first, second = trace.handoff_labels
    assert first.timestamp < second.timestamp
    assert (first.from_regime, first.to_regime) == (AGENT, HUMAN)
    assert (second.from_regime, second.to_regime) == (HUMAN, AGENT)
    assert next(e for e in trace.events if e.src_port == 51200).timestamp == first.timestamp
    assert (
        next(
            e for e in trace.events if e.kind == "tls_burst" and e.timestamp > first.timestamp
        ).timestamp
        == second.timestamp
    )


def test_overlapping_windows_maximize_matches_before_proximity() -> None:
    # Greedily pairing 10 with 11 would leave 14 unmatched.
    result = score_handoffs([label(14), label(10)], [detected(11), detected(7)], 3)
    assert result.matched == 2
    assert result.mean_absolute_error_s == 3
    assert result.direction_accuracy == 1


def test_nearest_detection_wins_even_if_direction_is_wrong() -> None:
    result = score_handoffs([label(10), label(30)], [detected(8), detected(11, True)], 5)
    assert result.matched == result.wrong_direction == 1
    assert result.mean_absolute_error_s == 1
    assert result.direction_accuracy == 0
    assert result.missed == result.extra == 1
    assert result.precision == result.recall == 0.5


def test_separate_traces_do_not_cancel_misses_and_extras() -> None:
    missed = score_handoffs([label(1)], [], 0)
    extra = score_handoffs([], [detected(1)], 0)
    assert missed.precision is None and extra.recall is None
    totals = HandoffMetrics.aggregate([missed, extra])
    assert totals.precision == totals.recall == 0
    assert totals.direction_accuracy is totals.mean_absolute_error_s is None
    duplicates = score_handoffs([label(1)], [detected(1), detected(1)], 0)
    assert duplicates.matched == duplicates.extra == 1
    assert duplicates.mean_absolute_error_s == 0


@pytest.mark.parametrize("tolerance", [-1, float("nan"), float("inf")])
def test_invalid_tolerance(tolerance: float) -> None:
    with pytest.raises(ValueError):
        score_handoffs([], [], tolerance)
