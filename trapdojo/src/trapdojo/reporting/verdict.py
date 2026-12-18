"""Synthetic epoch verdicts from settled, qualified evidence."""

from dataclasses import dataclass
from fractions import Fraction
import math

from .reconcile_delivery import DeliveryResult
from .reconcile_input import InputResult


@dataclass(frozen=True)
class Thresholds:
    """Scenario limits applied independently to input and each destination."""

    input_unexplained_max_count: int
    kernel_lost_max_fraction: float
    queue_lost_max_fraction: float
    parse_rejected_max_fraction: float
    missing_max_fraction: float
    multi_delivery_max_fraction: float
    forward_failures_max_count: int
    delivery_unexplained_max_fraction: float

    def __post_init__(self) -> None:
        for value in (self.input_unexplained_max_count, self.forward_failures_max_count):
            if type(value) is not int or value < 0:
                raise ValueError("count thresholds must be non-negative integers")
        for value in (self.kernel_lost_max_fraction, self.queue_lost_max_fraction,
                      self.parse_rejected_max_fraction, self.missing_max_fraction,
                      self.multi_delivery_max_fraction, self.delivery_unexplained_max_fraction):
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value) or not 0 <= value <= 1):
                raise ValueError("fraction thresholds must be between zero and one")


@dataclass(frozen=True)
class Verdict:
    """Outcome, responsible scope and explanatory reason codes."""

    state: str
    scope: str
    reasons: tuple[str, ...]


def _exceeds_fraction(count: int, total: int, limit: float) -> bool:
    fraction = Fraction(str(limit))
    return count * fraction.denominator > total * fraction.numerator


def evaluate_epoch(
    input_result: InputResult,
    delivery: DeliveryResult,
    thresholds: Thresholds,
    *,
    ledger_final: bool,
    settlement_expired: bool,
    evidence_valid: bool,
    counter_isolated: bool,
    invalid_scope: str,
    aborted: bool = False,
    aborted_scope: str = "rig",
) -> Verdict:
    """Evaluate one synthetic epoch only after settlement and evidence checks."""
    if any(type(value) is not bool for value in (
            ledger_final, settlement_expired, evidence_valid, counter_isolated, aborted)):
        raise ValueError("settlement and evidence flags must be booleans")
    if invalid_scope not in {"rig", "environment", "evidence"}:
        raise ValueError("invalid_scope must identify rig, environment, or evidence")
    if aborted_scope not in {"rig", "environment", "evidence"}:
        raise ValueError("aborted_scope must identify rig, environment, or evidence")
    if aborted:
        return Verdict("ABORTED", aborted_scope, ("run_aborted",))
    mismatch = input_result.offered != delivery.offered_count
    scope_mismatch = input_result.scope != delivery.scope
    ledger_mismatch = input_result.ledger_evidence != delivery.ledger_evidence
    unsettled = (not ledger_final or (
        not settlement_expired
        and (bool(delivery.missing) or (input_result.valid and input_result.unexplained > 0))
    ))
    if (unsettled or not evidence_valid or not counter_isolated or not input_result.valid
            or input_result.offered == 0 or mismatch or scope_mismatch or ledger_mismatch):
        reasons = tuple(code for condition, code in (
            (unsettled, "unsettled"),
            (not evidence_valid, "invalid_evidence"),
            (not counter_isolated, "counter_interval_not_isolated"),
            (not input_result.valid, input_result.invalid_reason or "invalid_input_counters"),
            (input_result.offered == 0, "no_offered_traffic"),
            (mismatch, "offered_count_mismatch"),
            (scope_mismatch, "epoch_scope_mismatch"),
            (ledger_mismatch, "ledger_evidence_mismatch"),
        ) if condition)
        scope = ("evidence" if not input_result.valid or mismatch or scope_mismatch or ledger_mismatch
                 or not counter_isolated else
                 "rig" if input_result.offered == 0 else invalid_scope)
        return Verdict("INVALID", scope, reasons)
    reasons: list[str] = []
    if input_result.unexplained > thresholds.input_unexplained_max_count:
        reasons.append("input_unexplained")
    for count, limit, code in (
        (input_result.kernel_lost, thresholds.kernel_lost_max_fraction, "kernel_lost"),
        (input_result.queue_lost, thresholds.queue_lost_max_fraction, "queue_lost"),
        (input_result.parse_rejected, thresholds.parse_rejected_max_fraction, "parse_rejected"),
    ):
        if _exceeds_fraction(count, input_result.offered, limit):
            reasons.append(code)
    for destination, count in delivery.expected_by_destination.items():
        if _exceeds_fraction(delivery.missing_by_destination.get(destination, 0), count,
                             thresholds.missing_max_fraction):
            reasons.append(f"missing:{destination}")
        if _exceeds_fraction(delivery.missing_by_destination.get(destination, 0), count,
                             thresholds.delivery_unexplained_max_fraction):
            reasons.append(f"delivery_unexplained:{destination}")
        if _exceeds_fraction(delivery.multiple_by_destination.get(destination, 0), count,
                             thresholds.multi_delivery_max_fraction):
            reasons.append(f"multiple:{destination}")
    if delivery.unexpected:
        reasons.append("unexpected_delivery")
    if sum(delivery.forward_failures.values()) > thresholds.forward_failures_max_count:
        reasons.append("forward_failures")
    return Verdict("FAIL" if reasons else "PASS", "sut", tuple(reasons))
