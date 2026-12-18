"""Synthetic batch accounting with safe transitions between measurement epochs."""

from dataclasses import dataclass

from .ledger import MAX_SEQUENCE, SuccessfulSequenceLedger
from .wire import EpochScope


@dataclass(frozen=True)
class PendingBatch:
    """Unsent tail of a batch, retaining its original epoch and sequence numbers."""

    epoch_id: int
    first_seq: int
    remaining: int
    attempts: int = 0


class SendAccounting:
    """Track partial sends and defer epoch transitions until their tails settle."""

    def __init__(self, stream_id: int, scope: EpochScope, max_retries: int) -> None:
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")
        self._ledger = SuccessfulSequenceLedger(stream_id, scope)
        self._max_retries = max_retries
        self._next_seq = 1
        self._pending: PendingBatch | None = None
        self._next_epoch: int | None = None
        self._closed = False

    @property
    def epoch_id(self) -> int:
        """Return the epoch currently owning the ledger."""
        return self._ledger.epoch_id

    @property
    def pending(self) -> PendingBatch | None:
        """Return the remaining unsent tail, if any."""
        return self._pending

    @property
    def transition_pending(self) -> bool:
        """Return whether a requested epoch is waiting for transition."""
        return self._next_epoch is not None

    def snapshot(self) -> dict[str, object]:
        """Return the current immutable ledger ranges and pending tail."""
        pending = self._pending
        return {
            "run_token_hex": self._ledger.scope.run_token.hex(),
            "stream_id": self._ledger.stream_id,
            "epoch_id": self._ledger.epoch_id,
            "accepted_ranges": self._ledger.accepted_ranges,
            "abandoned_ranges": self._ledger.abandoned,
            "pending": (None if pending is None else {
                "first_seq": pending.first_seq, "remaining": pending.remaining,
                "attempts": pending.attempts,
            }),
        }

    def reserve_batch(self, count: int) -> PendingBatch:
        """Reserve new sequence numbers only after prior work has settled."""
        if self._closed:
            raise RuntimeError("send accounting is closed")
        if self._pending is not None or self._next_epoch is not None:
            raise RuntimeError("settle the pending batch or complete the epoch transition first")
        if type(count) is not int or count < 1:
            raise ValueError("batch size must be a positive integer")
        if count > MAX_SEQUENCE - self._next_seq + 1:
            raise ValueError("batch exceeds the sequence range for this epoch")
        self._pending = PendingBatch(self.epoch_id, self._next_seq, count)
        self._next_seq += count
        return self._pending

    def record_result(self, accepted: int, reason: str | None = None) -> PendingBatch | None:
        """Record one send attempt and retain or abandon its unsent tail."""
        pending = self._pending
        if pending is None:
            raise RuntimeError("no batch is pending")
        if type(accepted) is not int or not 0 <= accepted <= pending.remaining:
            raise ValueError("accepted count must be within the pending batch")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise ValueError("send failure reason must be a non-empty string")
        if accepted:
            self._ledger.record_accepted(pending.first_seq, pending.first_seq + accepted - 1)
        remaining = pending.remaining - accepted
        if not remaining:
            self._pending = None
        elif pending.attempts >= self._max_retries:
            self._ledger.record_abandoned(
                pending.first_seq + accepted, pending.first_seq + pending.remaining - 1,
                reason if reason is not None else "retry_limit_exceeded",
            )
            self._pending = None
        else:
            self._pending = PendingBatch(pending.epoch_id, pending.first_seq + accepted,
                                         remaining, pending.attempts + 1)
        return self._pending

    def abandon_pending(self, reason: str) -> None:
        """Record the unsent tail when a run is explicitly stopped."""
        pending = self._pending
        if pending is None:
            raise RuntimeError("no batch is pending")
        self._ledger.record_abandoned(
            pending.first_seq, pending.first_seq + pending.remaining - 1, reason,
        )
        self._pending = None

    def request_epoch(self, epoch_id: int) -> None:
        """Request a later epoch without reassigning any pending packets."""
        if self._closed:
            raise RuntimeError("send accounting is closed")
        if self._next_epoch is not None:
            raise RuntimeError("an epoch transition is already pending")
        if type(epoch_id) is not int or not self.epoch_id < epoch_id < (1 << 32):
            raise ValueError("new epoch must be later and within the wire range")
        self._next_epoch = epoch_id

    def transition_epoch(self) -> SuccessfulSequenceLedger:
        """Start the requested epoch and return the settled old ledger for flushing."""
        if self._next_epoch is None:
            raise RuntimeError("no epoch transition has been requested")
        if self._pending is not None:
            raise RuntimeError("settle the pending batch before transitioning epochs")
        old_ledger = self._ledger
        old_ledger.finalize()
        next_scope = EpochScope(old_ledger.scope.run_token, self._next_epoch)
        self._ledger = SuccessfulSequenceLedger(old_ledger.stream_id, next_scope)
        self._next_seq = 1
        self._next_epoch = None
        return old_ledger

    def finish(self) -> SuccessfulSequenceLedger:
        """Close a settled stream and return its final ledger."""
        if self._closed:
            raise RuntimeError("send accounting is already closed")
        if self._pending is not None or self._next_epoch is not None:
            raise RuntimeError("settle pending work before closing send accounting")
        self._closed = True
        self._ledger.finalize()
        return self._ledger
