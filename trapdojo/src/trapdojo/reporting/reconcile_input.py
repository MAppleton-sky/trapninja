"""Reconcile offered inputs against aggregate stage counters."""

from dataclasses import dataclass
from typing import Mapping

from ..core.ledger import LedgerEvidence, SuccessfulSequenceLedger, snapshot_epoch_ledgers
from ..core.wire import EpochScope
from .confidence import Confidence, Evidence, confidence_for


@dataclass(frozen=True)
class InputResult:
    """Input accounting result and any counter-evidence validity failure."""

    scope: EpochScope
    ledger_evidence: LedgerEvidence
    offered: int
    accounted: int
    unexplained: int
    valid: bool
    invalid_reason: str | None
    kernel_lost: int
    queue_lost: int
    parse_rejected: int
    blocked: int
    accepted_for_forwarding: int
    stage_confidence: Confidence


def reconcile_input(
    ledgers: Mapping[tuple[int, int, int], SuccessfulSequenceLedger],
    *, kernel_lost: int, queue_lost: int, parse_rejected: int,
    blocked: int, accepted_for_forwarding: int, scope: EpochScope,
) -> InputResult:
    """Reconcile epoch-wide ledger totals against aggregate SUT counter deltas."""
    evidence = snapshot_epoch_ledgers(scope, ledgers)
    offered = sum(high - low + 1 for _, _, _, ranges, _ in evidence for low, high in ranges)
    values = (offered, kernel_lost, queue_lost, parse_rejected, blocked,
              accepted_for_forwarding)
    if any(type(value) is not int for value in values):
        raise ValueError("offered and counter deltas must be integers")
    accounted = sum(values[1:])
    difference = offered - accounted
    reason = ("negative_counter_delta" if any(value < 0 for value in values[1:])
              else "input_counter_overcount" if difference < 0 else None)
    return InputResult(scope, evidence, offered, accounted, difference, reason is None, reason,
                       kernel_lost, queue_lost, parse_rejected, blocked,
                       accepted_for_forwarding, confidence_for(Evidence.AGGREGATE_COUNTER))
