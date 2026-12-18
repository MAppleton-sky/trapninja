"""Inclusive sequence intervals and successful-send accounting."""

from bisect import bisect_left
import json
from typing import Mapping, TextIO

from .wire import EpochScope

Interval = tuple[int, int]
LedgerEvidence = tuple[
    tuple[int, int, int, tuple[Interval, ...], tuple[tuple[int, int, str], ...]], ...
]
MAX_SEQUENCE = (1 << 64) - 1


class IntervalSet:
    """Sorted, disjoint inclusive intervals of sequence numbers."""

    def __init__(self) -> None:
        self._ranges: list[Interval] = []

    @property
    def ranges(self) -> tuple[Interval, ...]:
        """Return the normalised intervals."""
        return tuple(self._ranges)

    def add(self, low: int, high: int) -> None:
        """Add and merge a range, including adjacent ranges."""
        if (type(low) is not int or type(high) is not int
                or not 1 <= low <= high <= MAX_SEQUENCE):
            raise ValueError("sequence interval must be within 1..2^64-1")
        index = bisect_left(self._ranges, (low, -1))
        if index and self._ranges[index - 1][1] + 1 >= low:
            index -= 1
        end = index
        while end < len(self._ranges) and self._ranges[end][0] <= high + 1:
            low = min(low, self._ranges[end][0])
            high = max(high, self._ranges[end][1])
            end += 1
        self._ranges[index:end] = [(low, high)]

    def contains(self, seq: int) -> bool:
        """Return whether a sequence belongs to the set."""
        index = bisect_left(self._ranges, (seq + 1, -1)) - 1
        return index >= 0 and self._ranges[index][0] <= seq <= self._ranges[index][1]

    def overlaps(self, low: int, high: int) -> bool:
        """Return whether an inclusive range intersects the set."""
        index = bisect_left(self._ranges, (low, -1))
        return ((index > 0 and self._ranges[index - 1][1] >= low)
                or (index < len(self._ranges) and self._ranges[index][0] <= high))

    def count(self) -> int:
        """Count the represented sequence numbers without expanding ranges."""
        return sum(high - low + 1 for low, high in self._ranges)

    def intersection(self, other: "IntervalSet") -> "IntervalSet":
        """Return sequence numbers present in both sets."""
        result = IntervalSet()
        left = right = 0
        while left < len(self._ranges) and right < len(other._ranges):
            low = max(self._ranges[left][0], other._ranges[right][0])
            high = min(self._ranges[left][1], other._ranges[right][1])
            if low <= high:
                result.add(low, high)
            if self._ranges[left][1] < other._ranges[right][1]:
                left += 1
            else:
                right += 1
        return result

    def difference(self, other: "IntervalSet") -> "IntervalSet":
        """Return sequence numbers present only in this set."""
        result = IntervalSet()
        right = 0
        for low, high in self._ranges:
            while right < len(other._ranges) and other._ranges[right][1] < low:
                right += 1
            current = low
            index = right
            while index < len(other._ranges) and other._ranges[index][0] <= high:
                other_low, other_high = other._ranges[index]
                if current < other_low:
                    result.add(current, min(high, other_low - 1))
                current = max(current, other_high + 1)
                if current > high:
                    break
                index += 1
            if current <= high:
                result.add(current, high)
        return result


class SuccessfulSequenceLedger:
    """Track accepted and abandoned sequences for one stream and epoch."""

    def __init__(self, stream_id: int, scope: EpochScope) -> None:
        if type(stream_id) is not int or not 0 <= stream_id < (1 << 16):
            raise ValueError("stream_id is outside its wire range")
        if not isinstance(scope, EpochScope):
            raise TypeError("scope must be an EpochScope")
        self._stream_id = stream_id
        self._scope = scope
        self._accepted = IntervalSet()
        self._abandoned = IntervalSet()
        self._abandoned_by_reason: dict[str, IntervalSet] = {}
        self._finalized = False

    @property
    def stream_id(self) -> int:
        """Return the stream owning this ledger."""
        return self._stream_id

    @property
    def scope(self) -> EpochScope:
        """Return the run and epoch owning this ledger."""
        return self._scope

    @property
    def epoch_id(self) -> int:
        """Return the ledger's epoch."""
        return self._scope.epoch_id

    @property
    def finalized(self) -> bool:
        """Return whether the ledger can no longer be changed."""
        return self._finalized

    def finalize(self) -> None:
        """Seal the ledger before it is used as final epoch evidence."""
        self._finalized = True

    @property
    def abandoned(self) -> tuple[tuple[int, int, str], ...]:
        """Return abandoned ranges with their reasons."""
        return tuple(sorted((low, high, reason)
                            for reason, intervals in self._abandoned_by_reason.items()
                            for low, high in intervals.ranges))

    @property
    def accepted_ranges(self) -> tuple[Interval, ...]:
        """Return accepted sequence ranges without exposing mutable ledger state."""
        return self._accepted.ranges

    def accepted_count(self) -> int:
        """Return the number of accepted sequences."""
        return self._accepted.count()

    def contains_accepted(self, seq: int) -> bool:
        """Return whether the kernel accepted the sequence."""
        return self._accepted.contains(seq)

    def record_accepted(self, seq_low: int, seq_high: int) -> None:
        """Record a range accepted by the kernel."""
        if self._finalized:
            raise RuntimeError("cannot modify a finalized ledger")
        if self._abandoned.overlaps(seq_low, seq_high):
            raise ValueError("accepted sequences overlap abandoned sequences")
        self._accepted.add(seq_low, seq_high)

    def record_abandoned(self, seq_low: int, seq_high: int, reason: str) -> None:
        """Record a range that was never accepted by the kernel."""
        if self._finalized:
            raise RuntimeError("cannot modify a finalized ledger")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("abandonment reason is required")
        if self._accepted.overlaps(seq_low, seq_high):
            raise ValueError("abandoned sequences overlap accepted sequences")
        if any(other_reason != reason and intervals.overlaps(seq_low, seq_high)
               for other_reason, intervals in self._abandoned_by_reason.items()):
            raise ValueError("abandoned sequences have conflicting reasons")
        self._abandoned.add(seq_low, seq_high)
        self._abandoned_by_reason.setdefault(reason, IntervalSet()).add(seq_low, seq_high)

    def high_water(self) -> int:
        """Return the last accepted sequence, or zero when none was accepted."""
        return self._accepted.ranges[-1][1] if self._accepted.ranges else 0

    def flush(self, out: TextIO) -> None:
        """Append a complete snapshot to a JSONL stream."""
        json.dump({"run_token_hex": self.scope.run_token.hex(),
                   "stream_id": self.stream_id, "epoch_id": self.epoch_id,
                   "accepted_ranges": self._accepted.ranges,
                   "abandoned_ranges": self.abandoned,
                   "accepted_seq_count": self._accepted.count(),
                   "abandoned_seq_count": self._abandoned.count(),
                   "last_accepted_seq": self.high_water()}, out, separators=(",", ":"))
        out.write("\n")


def snapshot_epoch_ledgers(
    scope: EpochScope, ledgers: Mapping[tuple[int, int, int], SuccessfulSequenceLedger],
) -> LedgerEvidence:
    """Validate and snapshot all finalized ledger ranges for one epoch."""
    if not isinstance(scope, EpochScope):
        raise TypeError("scope must be an EpochScope")
    snapshots = []
    for (generator_id, stream_id, epoch_id), ledger in ledgers.items():
        if (type(generator_id) is not int or not 0 <= generator_id < (1 << 16)
                or not isinstance(ledger, SuccessfulSequenceLedger)
                or type(stream_id) is not int or type(epoch_id) is not int
                or ledger.stream_id != stream_id or ledger.epoch_id != epoch_id
                or ledger.scope != scope or epoch_id != scope.epoch_id):
            raise ValueError("ledger identity does not match the requested epoch")
        if not ledger.finalized:
            raise ValueError("ledger must be finalized before epoch reconciliation")
        snapshots.append((generator_id, stream_id, epoch_id,
                          ledger.accepted_ranges, ledger.abandoned))
    return tuple(sorted(snapshots))
