"""Paced per-epoch packet production with exact send accounting."""

from collections.abc import Callable
from dataclasses import dataclass
import time

from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.send_accounting import SendAccounting
from trapdojo.core.template import Template
from trapdojo.core.wire import EpochScope, Identity


@dataclass(frozen=True)
class SendResult:
    """Outcome of one attempt to send a prefix of a batch."""

    accepted: int
    reason: str | None = None
    fatal: bool = False


@dataclass(frozen=True)
class EpochResult:
    """Final send ledger and timing for one epoch."""

    ledger: SuccessfulSequenceLedger
    elapsed_ns: int
    requested_rate_tps: int
    late_ns_max: int
    late_ns_p99_upper: int | None
    p99_within_1ms: bool
    packets_paced: int
    send_partials: int
    batch_sizes: dict[int, int]
    cpu_ns: int
    bytes_accepted: int


class WorkerError(RuntimeError):
    """Fatal send failure, carrying the finalized accounting evidence."""

    def __init__(self, message: str, ledger: SuccessfulSequenceLedger) -> None:
        super().__init__(message)
        self.ledger = ledger


def run_epoch(
    *,
    scope: EpochScope,
    generator_id: int,
    stream_id: int,
    template: Template | Callable[[int], Template],
    rate_tps: int,
    duration_ns: int,
    batch_size: int,
    max_retries: int,
    send: Callable[[list[tuple[int, bytes]]], SendResult],
    clock: Callable[[], int] = time.monotonic_ns,
    sleep: Callable[[float], None] = time.sleep,
    report: Callable[[dict[str, object]], None] | None = None,
) -> EpochResult:
    """Send one epoch; retry or explicitly abandon tails before finalizing."""
    for name, value, maximum in (
        ("rate_tps", rate_tps, 1_000_000_000),
        ("duration_ns", duration_ns, (1 << 63) - 1),
        ("batch_size", batch_size, 1024),
    ):
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f"{name} must be in 1..{maximum}")
    accounting = SendAccounting(stream_id, scope, max_retries)
    start = clock()
    cpu_start = time.process_time_ns()
    deadline = start
    end = start + duration_ns
    next_report = start + 1_000_000_000
    granted_total = 0
    late_ns_max = 0
    lateness_histogram = [0] * 10001
    within_1ms = 0
    packets_paced = 0
    send_partials = 0
    batch_sizes: dict[int, int] = {}
    bytes_accepted = 0

    def publish(now_ns: int) -> None:
        if report is None:
            return
        snapshot = accounting.snapshot()
        snapshot.update({
            "elapsed_ns": now_ns - start, "requested_rate_tps": rate_tps,
            "bytes_accepted": bytes_accepted, "packets_paced": packets_paced,
            "pacing_lateness_ns_max": late_ns_max, "send_partials": send_partials,
            "batch_size_histogram": dict(batch_sizes),
        })
        report(snapshot)

    while True:
        now = clock()
        if report is not None and now >= next_report:
            publish(now)
            next_report = now + 1_000_000_000
        if now >= end:
            break
        if now < deadline:
            sleep((min(deadline, end) - now) / 1e9)
            continue
        late_ns_max = max(late_ns_max, now - deadline)
        # Integer division against the absolute start avoids cumulative drift.
        due_total = ((now - start) * rate_tps // 1_000_000_000) + 1
        count = min(batch_size, due_total - granted_total)
        lateness = now - deadline
        lateness_histogram[min(lateness // 100_000, 10000)] += count
        packets_paced += count
        if lateness <= 1_000_000:
            within_1ms += count
        batch_sizes[count] = batch_sizes.get(count, 0) + 1
        pending = accounting.reserve_batch(count)
        packets = [
            (seq, (template if isinstance(template, Template) else template(seq)).patch(
                Identity(scope.run_token, generator_id, stream_id, scope.epoch_id, seq)))
            for seq in range(pending.first_seq, pending.first_seq + pending.remaining)
        ]
        granted_total += count
        while packets:
            retry_now = clock() if report is not None else 0
            if report is not None and retry_now >= next_report:
                publish(retry_now)
                next_report = retry_now + 1_000_000_000
            try:
                result = send(packets)
            except OSError as exc:
                accounting.abandon_pending(f"send_error_{exc.errno}")
                raise WorkerError(f"send failed with errno {exc.errno}",
                                  accounting.finish()) from exc
            if (not isinstance(result, SendResult)
                    or type(result.fatal) is not bool
                    or (result.reason is not None
                        and (not isinstance(result.reason, str) or not result.reason.strip()))):
                accounting.abandon_pending("invalid_sender_result")
                raise WorkerError("sender returned an invalid result", accounting.finish())
            if type(result.accepted) is not int or not 0 <= result.accepted <= len(packets):
                accounting.abandon_pending("invalid_sender_result")
                raise WorkerError("sender returned an invalid accepted count", accounting.finish())
            if result.accepted < len(packets):
                send_partials += 1
            bytes_accepted += sum(len(payload) for _, payload in packets[:result.accepted])
            pending = accounting.record_result(result.accepted, result.reason)
            packets = packets[result.accepted:]
            if result.fatal:
                if pending is not None:
                    accounting.abandon_pending(result.reason or "fatal_send_error")
                raise WorkerError(f"fatal send error: {result.reason or 'unknown'}",
                                  accounting.finish())
            if pending is None:
                break
        deadline = start + (granted_total * 1_000_000_000 + rate_tps - 1) // rate_tps
    target_rank = (packets_paced * 99 + 99) // 100
    cumulative = 0
    p99_upper = None
    for index, frequency in enumerate(lateness_histogram):
        cumulative += frequency
        if cumulative >= target_rank and packets_paced:
            p99_upper = (index + 1) * 100_000 if index < 10000 else None
            break
    return EpochResult(
        accounting.finish(), max(0, clock() - start), rate_tps, late_ns_max, p99_upper,
        packets_paced > 0 and within_1ms * 100 >= packets_paced * 99,
        packets_paced, send_partials, batch_sizes, time.process_time_ns() - cpu_start, bytes_accepted,
    )
