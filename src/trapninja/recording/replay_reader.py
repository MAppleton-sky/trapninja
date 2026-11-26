"""Bounded offline IPv4/UDP reassembly using capture time, not live timer threads."""

import ipaddress

from .inspection import ipv4_frame
from .replay_profile import ReplayError


class DatagramReader:
    """Reject ambiguous/incomplete evidence rather than replaying partial UDP payloads."""

    def __init__(self) -> None:
        self.pending: dict[tuple, dict] = {}
        self.buffered = 0
        self.watermark = 0
        self.reassembled = 0

    def feed(
        self, timestamp: int, frame: bytes, original: int, linktype: int
    ) -> tuple[str, int, bytes] | None:
        """Return a complete source/port/payload tuple, or await more fragments."""
        self.watermark = max(self.watermark, timestamp)
        if any(self.watermark - item["timestamp"] > 30_000_000 for item in self.pending.values()):
            raise ReplayError("Offline fragment assembly exceeded 30 seconds of capture time")
        if len(frame) != original:
            raise ReplayError("Truncated capture frame cannot be replayed")
        ip = ipv4_frame(frame, linktype)
        if ip is None:
            return None
        if len(ip) < 20 or ip[0] >> 4 != 4:
            raise ReplayError("Invalid replay IPv4 header")
        header, total = (ip[0] & 15) * 4, int.from_bytes(ip[2:4], "big")
        if header < 20 or total < header or total > len(ip):
            raise ReplayError("Invalid replay IPv4 lengths")
        if ip[9] != 17:
            return None
        source = str(ipaddress.IPv4Address(ip[12:16]))
        payload = ip[header:total]
        flags = int.from_bytes(ip[6:8], "big")
        if flags & 0x8000 or (flags & 0x4000 and flags & 0x3FFF):
            raise ReplayError("Invalid IPv4 fragmentation flags")
        if flags & 0x3FFF:
            offset, more = (flags & 8191) * 8, bool(flags & 0x2000)
            end = offset + len(payload)
            if not payload or end > 65515 or (more and len(payload) % 8):
                raise ReplayError("Invalid offline fragment size/alignment")
            key = (ip[12:20], ip[4:6], ip[9])
            if key not in self.pending:
                if len(self.pending) >= 64:
                    raise ReplayError("Offline reassembly exceeds 64 pending datagrams")
                self.pending[key] = {"parts": {}, "end": None, "timestamp": timestamp}
            item = self.pending[key]
            parts = item["parts"]
            if (
                len(parts) >= 128 or self.buffered + len(payload) > 4 * 1024 * 1024
                or any(offset < start + len(data) and start < end for start, data in parts.items())
                or (item["end"] is not None and (end >= item["end"] or not more))
                or (not more and any(start + len(data) > end for start, data in parts.items()))
            ):
                raise ReplayError("Overlapping, inconsistent or excessive offline fragments")
            parts[offset] = payload
            self.buffered += len(payload)
            if not more:
                item["end"] = end
            position = 0
            for start in sorted(parts):
                if start != position:
                    return None
                position += len(parts[start])
            if position != item["end"]:
                return None
            payload = b"".join(parts[start] for start in sorted(parts))
            self.buffered -= len(payload)
            del self.pending[key]
            self.reassembled += 1
        if len(payload) < 8:
            raise ReplayError("Incomplete replay UDP header")
        length = int.from_bytes(payload[4:6], "big")
        if length < 8 or length != len(payload):
            raise ReplayError("Invalid replay UDP datagram length")
        return source, int.from_bytes(payload[2:4], "big"), payload[8:]

    def finish(self) -> None:
        """Refuse an apparently successful run when fragment evidence is incomplete."""
        if self.pending:
            raise ReplayError("Capture contains incomplete fragmented datagrams; no partial replay")
