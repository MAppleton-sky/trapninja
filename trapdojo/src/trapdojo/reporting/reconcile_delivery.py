"""Reconcile exact delivery observations without treating duplicates as successes."""

from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping

from ..core.ledger import LedgerEvidence, SuccessfulSequenceLedger, snapshot_epoch_ledgers
from ..core.obligation import Obligation, RoutingConfig, TrapKey, build_obligations
from ..core.wire import EpochScope
from .confidence import Confidence, Evidence, confidence_for


@dataclass(frozen=True)
class DeliveryResult:
    """Summary of expected obligations and observed datagrams."""

    scope: EpochScope
    ledger_evidence: LedgerEvidence
    offered_count: int
    obligations_total: int
    datagrams_received: int
    unique_delivery_obligations_satisfied: int
    duplicate_datagrams: int
    sequences_delivered_exactly_once: int
    sequences_delivered_multiple_times: int
    missing: frozenset[Obligation]
    not_expected_filtered: frozenset[Obligation]
    not_expected_redirected_away: frozenset[Obligation]
    unexpected: frozenset[Obligation]
    unexpected_datagrams: int
    expected_by_destination: Mapping[str, int]
    missing_by_destination: Mapping[str, int]
    multiple_by_destination: Mapping[str, int]
    forward_failures: Mapping[str, int]
    forward_failure_confidence: Confidence
    observation_confidence: Confidence
    missing_confidence: Confidence


def reconcile_delivery(
    traps: Mapping[TrapKey, tuple[str, str]],
    config: RoutingConfig,
    observations: Iterable[Obligation],
    *,
    scope: EpochScope,
    ledgers: Mapping[tuple[int, int, int], SuccessfulSequenceLedger],
    forward_failures: Mapping[str, int],
) -> DeliveryResult:
    """Derive and reconcile delivery obligations from ledger-backed routing inputs."""
    plan = build_obligations(traps, config, scope=scope, ledgers=ledgers)
    obligations = plan.expected
    all_arrivals = Counter(observations)
    if any(item.trap not in plan.offered_traps for item in all_arrivals):
        raise ValueError("observations include unoffered traps")
    unexpected = frozenset(all_arrivals.keys() - obligations)
    arrivals = Counter({item: count for item, count in all_arrivals.items()
                        if item in obligations})
    failures = dict(forward_failures)
    if any(not isinstance(dest, str) or not dest or type(count) is not int or count < 0
           for dest, count in failures.items()):
        raise ValueError("forward failures must map destinations to non-negative counts")
    expected_destinations = {item.destination for item in obligations}
    if failures.keys() != expected_destinations:
        raise ValueError("forward failure evidence must cover exactly the expected destinations")
    satisfied = len(arrivals)
    expected_received = sum(arrivals.values())
    received = sum(all_arrivals.values())
    missing = frozenset(obligations - arrivals.keys())
    return DeliveryResult(
        scope, snapshot_epoch_ledgers(scope, ledgers), len(plan.offered_traps),
        len(obligations), received, satisfied,
        expected_received - satisfied,
        sum(count == 1 for count in arrivals.values()),
        sum(count > 1 for count in arrivals.values()),
        missing, plan.not_expected_filtered, plan.not_expected_redirected_away,
        unexpected, sum(all_arrivals[item] for item in unexpected),
        dict(Counter(item.destination for item in obligations)),
        dict(Counter(item.destination for item in missing)),
        dict(Counter(item.destination for item, count in arrivals.items() if count > 1)),
        failures,
        confidence_for(Evidence.SHARED_DESTINATION_COUNTER),
        confidence_for(Evidence.OBSERVATION),
        confidence_for(Evidence.NONE),
    )
