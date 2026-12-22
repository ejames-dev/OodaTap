"""One-to-one evaluation of labeled transitions, independent of detector scoring."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from math import isfinite
from statistics import mean

from pydantic import BaseModel, computed_field

from oodatap.schemas import HandoffEvent, RegimeType


class HandoffLabel(BaseModel):
    timestamp: float
    from_regime: RegimeType
    to_regime: RegimeType


class HandoffMetrics(BaseModel):
    expected: int
    detected: int
    matched: int
    wrong_direction: int
    absolute_errors_s: list[float]

    @computed_field
    @property
    def missed(self) -> int:
        return self.expected - self.matched

    @computed_field
    @property
    def extra(self) -> int:
        return self.detected - self.matched

    @computed_field
    @property
    def precision(self) -> float | None:
        return self.matched / self.detected if self.detected else None

    @computed_field
    @property
    def recall(self) -> float | None:
        return self.matched / self.expected if self.expected else None

    @computed_field
    @property
    def direction_accuracy(self) -> float | None:
        return (self.matched - self.wrong_direction) / self.matched if self.matched else None

    @computed_field
    @property
    def mean_absolute_error_s(self) -> float | None:
        return mean(self.absolute_errors_s) if self.absolute_errors_s else None

    @classmethod
    def aggregate(cls, rows: Iterable[HandoffMetrics]) -> HandoffMetrics:
        traces = list(rows)
        return cls(
            expected=sum(t.expected for t in traces),
            detected=sum(t.detected for t in traces),
            matched=sum(t.matched for t in traces),
            wrong_direction=sum(t.wrong_direction for t in traces),
            absolute_errors_s=[e for t in traces for e in t.absolute_errors_s],
        )


def score_handoffs(
    labels: Sequence[HandoffLabel], detections: Sequence[HandoffEvent], tolerance_s: float
) -> HandoffMetrics:
    """Maximize chronological matches, then minimize total absolute time error.

    Direction is evaluated after pairing so it cannot bias the time alignment.
    Each DP cell holds (match count, negative total error, wrong directions, errors).
    """
    if not isfinite(tolerance_s) or tolerance_s < 0:
        raise ValueError("Handoff tolerance must be finite and nonnegative")
    ordered = sorted(detections, key=lambda d: d.timestamp)
    empty = (0, 0.0, 0, ())
    previous = [empty] * (len(ordered) + 1)
    for label in sorted(labels, key=lambda item: item.timestamp):
        current = [empty]
        for j, detection in enumerate(ordered, 1):
            candidates = [previous[j], current[-1]]
            error = abs(label.timestamp - detection.timestamp)
            if error <= tolerance_s:
                count, neg_error, wrong, errors = previous[j - 1]
                mismatch = (label.from_regime, label.to_regime) != (
                    detection.from_regime,
                    detection.to_regime,
                )
                candidates.append(
                    (count + 1, neg_error - error, wrong + mismatch, (*errors, error))
                )
            current.append(max(candidates, key=lambda cell: cell[:2]))
        previous = current
    matched, _, wrong, errors = previous[-1]
    return HandoffMetrics(
        expected=len(labels),
        detected=len(ordered),
        matched=matched,
        wrong_direction=wrong,
        absolute_errors_s=list(errors),
    )
