"""Count arrivals and reconcile them against a finalized send ledger."""

from trapdojo.core.ledger import IntervalSet, SuccessfulSequenceLedger
from trapdojo.core.wire import EpochScope, Identity


class GapTracker:
    """Track one stream and epoch without expanding ordinary contiguous ranges."""

    def __init__(self, generator_id: int, stream_id: int, scope: EpochScope) -> None:
        if (type(generator_id) is not int or not 0 <= generator_id < 1 << 16
                or type(stream_id) is not int or not 0 <= stream_id < 1 << 16
                or not isinstance(scope, EpochScope)):
            raise ValueError("invalid generator, stream, or epoch scope")
        self._generator_id = generator_id
        self._stream_id = stream_id
        self._scope = scope
        self._received = IntervalSet()
        self._repeats: dict[int, int] = {}
        self._datagrams = 0

    def record(self, identity: Identity) -> None:
        """Record one valid identity, including repeated arrivals."""
        if (not isinstance(identity, Identity) or identity.run_token != self._scope.run_token
                or identity.epoch_id != self._scope.epoch_id
                or identity.generator_id != self._generator_id
                or identity.stream_id != self._stream_id):
            raise ValueError("identity does not match the tracker scope")
        seq = identity.seq
        if type(seq) is not int or not 1 <= seq < 1 << 64:
            raise ValueError("identity sequence is outside the wire range")
        if self._received.contains(seq):
            self._repeats[seq] = self._repeats.get(seq, 0) + 1
        else:
            self._received.add(seq, seq)
        self._datagrams += 1

    def snapshot(self) -> dict[str, object]:
        """Return run-bound, lossless evidence for offline reconciliation."""
        return {
            "run_token_hex": self._scope.run_token.hex(), "generator_id": self._generator_id,
            "stream_id": self._stream_id, "epoch_id": self._scope.epoch_id,
            "received_ranges": self._received.ranges,
            "repeats": sorted(self._repeats.items()), "datagrams_received": self._datagrams,
        }

    @classmethod
    def from_snapshot(cls, data: dict[str, object], scope: EpochScope, *,
                      generator_id: int, stream_id: int) -> "GapTracker":
        """Restore strictly validated receiver evidence."""
        if (not isinstance(data, dict) or data.get("run_token_hex") != scope.run_token.hex()
                or data.get("generator_id") != generator_id or data.get("stream_id") != stream_id
                or data.get("epoch_id") != scope.epoch_id):
            raise ValueError("receiver evidence does not match the tracker scope")
        ranges, repeats, total = data.get("received_ranges"), data.get("repeats"), data.get("datagrams_received")
        if not isinstance(ranges, list) or not isinstance(repeats, list) or type(total) is not int or total < 0:
            raise ValueError("invalid receiver evidence format")
        tracker = cls(generator_id, stream_id, scope)
        for item in ranges:
            if not isinstance(item, list) or len(item) != 2:
                raise ValueError("invalid receiver interval")
            tracker._received.add(item[0], item[1])
        if list(map(list, tracker._received.ranges)) != ranges:
            raise ValueError("receiver intervals must be sorted, disjoint and normalized")
        for item in repeats:
            if (not isinstance(item, list) or len(item) != 2 or type(item[0]) is not int
                    or type(item[1]) is not int or item[1] < 1
                    or not tracker._received.contains(item[0]) or item[0] in tracker._repeats):
                raise ValueError("invalid receiver duplicate evidence")
            tracker._repeats[item[0]] = item[1]
        if total != tracker._received.count() + sum(tracker._repeats.values()):
            raise ValueError("receiver datagram count does not match its ranges")
        tracker._datagrams = total
        return tracker

    def reconcile(
        self, ledger: SuccessfulSequenceLedger, *, generator_id: int,
    ) -> dict[str, object]:
        """Compare arrivals to the exact accepted ranges, not the high-water mark."""
        if not isinstance(ledger, SuccessfulSequenceLedger) or not ledger.finalized:
            raise ValueError("a finalized successful-sequence ledger is required")
        if (type(generator_id) is not int or generator_id != self._generator_id
                or ledger.stream_id != self._stream_id or ledger.scope != self._scope):
            raise ValueError("ledger does not match the tracker scope")
        accepted = IntervalSet()
        for low, high in ledger.accepted_ranges:
            accepted.add(low, high)
        delivered = accepted.intersection(self._received)
        missing = accepted.difference(self._received)
        unexpected = self._received.difference(accepted)
        duplicate_datagrams = sum(count for seq, count in self._repeats.items()
                                  if accepted.contains(seq))
        multiple = sum(1 for seq in self._repeats if accepted.contains(seq))
        return {
            "datagrams_received": self._datagrams,
            "unique_delivery_obligations_satisfied": delivered.count(),
            "duplicate_datagrams": duplicate_datagrams,
            "sequences_delivered_exactly_once": delivered.count() - multiple,
            "sequences_delivered_multiple_times": multiple,
            "missing_sequences": missing.count(),
            "missing_ranges": missing.ranges,
            "unexpected_sequences": unexpected.count(),
            "unexpected_datagrams": unexpected.count() + sum(
                count for seq, count in self._repeats.items() if not accepted.contains(seq)),
        }
