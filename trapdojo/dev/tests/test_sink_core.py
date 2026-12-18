"""Sink validation and ledger-based delivery accounting tests."""

import pytest
import socket
from threading import Thread

from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.template import build_template
from trapdojo.core.template import _oid
from trapdojo.core.wire import EpochScope, Identity
from trapdojo.sink.extractor import ExpectedIdentity, RejectedDatagram, extract_identity
from trapdojo.sink.gap_tracker import GapTracker
from trapdojo.sink.listener import receive


TOKEN = bytes(range(16))
SCOPE = EpochScope(TOKEN, 2)


def ident(seq=1, **overrides):
    values = dict(run_token=TOKEN, generator_id=3, stream_id=4, epoch_id=2, seq=seq)
    values.update(overrides)
    return Identity(**values)


def packet(identity):
    return build_template(
        b"test-community", "1.3.6.1.6.3.1.1.5.3", identity, 0,
        (("1.3.6.1.4.1.1.1", b"a"), ("1.3.6.1.4.1.1.2", b"b"),
         ("1.3.6.1.4.1.1.3", b"c")),
    ).payload


def expected():
    return ExpectedIdentity(TOKEN, frozenset({(3, 4)}), frozenset({2}), 100)


def test_extractor_accepts_only_complete_matching_identity():
    value = ident(5)
    assert extract_identity(packet(value), expected()) == value
    for bad in (packet(value)[:-1], packet(value) + b"\x00", b"\x30\x80\x00\x00"):
        with pytest.raises(RejectedDatagram, match="ber_malformed"):
            extract_identity(bad, expected())


def test_extractor_rejects_bad_notification_and_wrong_identity_oid():
    raw = packet(ident())
    mandatory = _oid("1.3.6.1.2.1.1.3.0")
    broken = raw.replace(mandatory, mandatory[:-1] + b"\x01", 1)
    with pytest.raises(RejectedDatagram, match="ber_malformed"):
        extract_identity(broken, expected())
    identity_oid = _oid("1.3.6.1.3.5850.1.1")
    wrong_oid = raw.replace(identity_oid, identity_oid[:-1] + b"\x02", 1)
    with pytest.raises(RejectedDatagram, match="missing_identity"):
        extract_identity(wrong_oid, expected())


@pytest.mark.parametrize(("value", "reason"), [
    (ident(run_token=b"x" * 16), "wrong_run"),
    (ident(generator_id=7), "unknown_stream"),
    (ident(epoch_id=3), "unknown_epoch"),
    (ident(seq=101), "sequence_out_of_range"),
])
def test_extractor_rejects_other_runs_streams_epochs_and_out_of_bounds(value, reason):
    with pytest.raises(RejectedDatagram, match=reason):
        extract_identity(packet(value), expected())


def test_tracker_compares_exact_ledger_not_high_water_and_separates_duplicates():
    ledger = SuccessfulSequenceLedger(4, SCOPE)
    ledger.record_accepted(1, 2)
    ledger.record_abandoned(3, 3, "send_failed")
    ledger.record_accepted(4, 4)
    ledger.finalize()
    tracker = GapTracker(3, 4, SCOPE)
    for seq in (1, 1, 1, 3, 3, 4):
        tracker.record(ident(seq))
    result = tracker.reconcile(ledger, generator_id=3)
    assert result == {
        "datagrams_received": 6,
        "unique_delivery_obligations_satisfied": 2,
        "duplicate_datagrams": 2,
        "sequences_delivered_exactly_once": 1,
        "sequences_delivered_multiple_times": 1,
        "missing_sequences": 1,
        "missing_ranges": ((2, 2),),
        "unexpected_sequences": 1,
        "unexpected_datagrams": 2,
    }


def test_tracker_rejects_wrong_scope_and_unfinalized_ledger():
    tracker = GapTracker(3, 4, SCOPE)
    with pytest.raises(ValueError, match="scope"):
        tracker.record(ident(generator_id=5))
    ledger = SuccessfulSequenceLedger(4, SCOPE)
    with pytest.raises(ValueError, match="finalized"):
        tracker.reconcile(ledger, generator_id=3)
    ledger.finalize()
    other = GapTracker(3, 4, EpochScope(b"x" * 16, 2))
    with pytest.raises(ValueError, match="scope"):
        other.reconcile(ledger, generator_id=3)
    with pytest.raises(ValueError, match="scope"):
        tracker.reconcile(ledger, generator_id=9)


def test_listener_counts_valid_invalid_and_truncated_loopback_datagrams():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            results = []
            thread = Thread(target=lambda: results.append(
                receive(receiver, expected(), duration_s=0.25, max_datagram_bytes=512)))
            thread.start()
            sender.sendto(packet(ident(1)), receiver.getsockname())
            sender.sendto(b"not ber", receiver.getsockname())
            sender.sendto(b"x" * 1024, receiver.getsockname())
            thread.join(timeout=2)
            assert not thread.is_alive()
    result = results[0]
    assert result.rejected == {"ber_malformed": 1, "truncated": 1}
    ledger = SuccessfulSequenceLedger(4, SCOPE)
    ledger.record_accepted(1, 1)
    ledger.finalize()
    assert result.trackers[(3, 4, 2)].reconcile(ledger, generator_id=3)["missing_sequences"] == 0
    assert result.socket_drops is None or result.socket_drops == 0
    assert (result.socket_drops is None) == (result.drop_evidence_error is not None)
