"""Evidence confidence categories for reconciliation."""

from enum import Enum


class Confidence(str, Enum):
    """How precisely evidence can identify an outcome."""

    PROVEN = "proven"
    AGGREGATE_ACCOUNTED = "aggregate_accounted"
    TEMPORALLY_CORRELATED = "temporally_correlated"
    UNEXPLAINED = "unexplained"


class Evidence(str, Enum):
    """Evidence types whose attribution precision is known."""

    OBSERVATION = "observation"
    LEDGER = "ledger"
    AGGREGATE_COUNTER = "aggregate_counter"
    SHARED_DESTINATION_COUNTER = "shared_destination_counter"
    NONE = "none"


_CONFIDENCE = {
    Evidence.OBSERVATION: Confidence.PROVEN,
    Evidence.LEDGER: Confidence.PROVEN,
    Evidence.AGGREGATE_COUNTER: Confidence.AGGREGATE_ACCOUNTED,
    Evidence.SHARED_DESTINATION_COUNTER: Confidence.TEMPORALLY_CORRELATED,
    Evidence.NONE: Confidence.UNEXPLAINED,
}


def confidence_for(evidence: Evidence) -> Confidence:
    """Return the maximum confidence justified by an evidence type."""
    return _CONFIDENCE[evidence]
