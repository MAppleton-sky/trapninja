"""Verify paced generator accounting without opening network sockets."""

import errno

import pytest

from trapdojo.core.template import build_template
from trapdojo.core.wire import EpochScope, Identity
from trapdojo.generator.worker import SendResult, WorkerError, run_epoch


class Clock:
    def __init__(self):
        self.now = 0

    def read(self):
        return self.now

    def sleep(self, seconds):
        self.now += round(seconds * 1_000_000_000)


def template():
    return build_template(
        b"test-community", "1.3.6.1.6.3.1.1.5.3",
        Identity(b"a" * 16, 1, 2, 1, 1), 0,
        (("1.3.6.1.4.1.1.1", b"a"), ("1.3.6.1.4.1.1.2", b"b"),
         ("1.3.6.1.4.1.1.3", b"c")),
    )


def run(send, clock, retries=1):
    return run_epoch(
        scope=EpochScope(b"a" * 16, 1), generator_id=1, stream_id=2,
        template=template(), rate_tps=10, duration_ns=1_000_000_000,
        batch_size=4, max_retries=retries, send=send,
        clock=clock.read, sleep=clock.sleep,
    )


def test_pacing_and_retried_tail_preserve_the_original_sequences():
    clock = Clock()
    attempts = []

    def send(packets):
        seqs = [seq for seq, _ in packets]
        attempts.append(seqs)
        if len(attempts) == 1:
            clock.now += 400_000_000
            return SendResult(1)
        if len(attempts) == 2:
            return SendResult(1, "buffer_full")
        return SendResult(len(packets))

    result = run(send, clock)
    assert attempts[:3] == [[1], [2, 3, 4, 5], [3, 4, 5]]
    assert result.ledger.accepted_ranges == ((1, 10),)
    assert result.ledger.abandoned == ()
    assert result.elapsed_ns == 1_000_000_000
    assert not result.p99_within_1ms


def test_retry_exhaustion_records_the_exact_unsent_tail():
    clock = Clock()

    def send(packets):
        clock.now += 400_000_000
        return SendResult(0, "buffer_full")

    result = run(send, clock, retries=1)
    assert result.ledger.accepted_ranges == ()
    assert result.ledger.abandoned == ((1, 5, "buffer_full"),)


def test_unrecoverable_send_error_exposes_finalized_ledger():
    clock = Clock()

    def send(_packets):
        raise OSError(errno.ENETUNREACH, "unreachable")

    with pytest.raises(WorkerError) as error:
        run(send, clock)
    assert error.value.ledger.finalized
    assert error.value.ledger.abandoned == ((1, 1, f"send_error_{errno.ENETUNREACH}"),)
