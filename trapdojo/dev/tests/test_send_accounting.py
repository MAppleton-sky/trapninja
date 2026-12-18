"""Synthetic checks of partial sends and epoch transitions."""

from hypothesis import given, strategies as st
import pytest

from trapdojo.core.ledger import MAX_SEQUENCE
from trapdojo.core.send_accounting import SendAccounting
from trapdojo.core.wire import EpochScope


def scope(epoch):
    return EpochScope(bytes(range(16)), epoch)


def test_pending_tail_is_settled_before_epoch_changes():
    accounting = SendAccounting(stream_id=2, scope=scope(7), max_retries=2)
    batch = accounting.reserve_batch(5)
    assert (batch.epoch_id, batch.first_seq, batch.remaining) == (7, 1, 5)
    tail = accounting.record_result(2)
    assert (tail.epoch_id, tail.first_seq, tail.remaining) == (7, 3, 3)
    accounting.request_epoch(8)
    with pytest.raises(RuntimeError, match="settle"):
        accounting.transition_epoch()
    with pytest.raises(RuntimeError, match="settle"):
        accounting.reserve_batch(1)
    tail = accounting.record_result(1)
    assert (tail.epoch_id, tail.first_seq, tail.remaining) == (7, 4, 2)
    assert accounting.record_result(0, reason="ENOBUFS") is None
    previous = accounting.transition_epoch()
    assert previous.accepted_ranges == ((1, 3),)
    assert previous.abandoned == ((4, 5, "ENOBUFS"),)
    current = accounting.reserve_batch(1)
    assert (current.epoch_id, current.first_seq) == (8, 1)
    accounting.record_result(1)
    final = accounting.finish()
    assert final.accepted_ranges == ((1, 1),)
    assert final.scope == scope(8)


def test_zero_retries_abandons_unsent_tail_without_marking_it_offered():
    accounting = SendAccounting(stream_id=2, scope=scope(1), max_retries=0)
    accounting.reserve_batch(4)
    assert accounting.record_result(1) is None
    ledger = accounting.finish()
    assert ledger.accepted_ranges == ((1, 1),)
    assert ledger.abandoned == ((2, 4, "retry_limit_exceeded"),)


def test_retry_accepts_old_epoch_tail_before_transition():
    accounting = SendAccounting(stream_id=2, scope=scope(4), max_retries=1)
    accounting.reserve_batch(2)
    accounting.record_result(1)
    accounting.request_epoch(5)
    assert accounting.transition_pending
    assert accounting.record_result(1) is None
    previous = accounting.transition_epoch()
    assert previous.finalized
    assert previous.accepted_ranges == ((1, 2),)
    assert previous.abandoned == ()
    assert not accounting.transition_pending
    assert accounting.reserve_batch(1).epoch_id == 5
    accounting.record_result(1)
    accounting.finish()


def test_invalid_results_do_not_change_pending_batch():
    accounting = SendAccounting(stream_id=2, scope=scope(1), max_retries=1)
    batch = accounting.reserve_batch(2)
    with pytest.raises(ValueError, match="accepted count"):
        accounting.record_result(3)
    assert accounting.pending == batch
    accounting.abandon_pending("operator_stop")
    assert accounting.finish().abandoned == ((1, 2, "operator_stop"),)


def test_sequence_range_and_closed_accounting_are_enforced():
    accounting = SendAccounting(stream_id=0, scope=scope(0), max_retries=0)
    accounting.reserve_batch(MAX_SEQUENCE)
    accounting.record_result(MAX_SEQUENCE)
    with pytest.raises(ValueError, match="sequence range"):
        accounting.reserve_batch(1)
    accounting.finish()
    with pytest.raises(RuntimeError, match="closed"):
        accounting.reserve_batch(1)


@given(st.integers(min_value=1, max_value=100), st.data())
def test_partial_results_account_for_every_sequence_once(size, data):
    accounting = SendAccounting(stream_id=4, scope=scope(2), max_retries=3)
    pending = accounting.reserve_batch(size)
    accepted = 0
    while pending is not None:
        count = data.draw(st.integers(min_value=0, max_value=pending.remaining))
        accepted += count
        pending = accounting.record_result(count)
    ledger = accounting.finish()
    abandoned = sum(high - low + 1 for low, high, _ in ledger.abandoned)
    assert ledger.accepted_count() == accepted
    assert accepted + abandoned == size
    for low, high, _ in ledger.abandoned:
        assert not any(ledger.contains_accepted(seq) for seq in range(low, high + 1))
