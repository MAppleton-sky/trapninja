"""Validate classic pcap captures of the direct generator-to-sink path."""

import ipaddress
from pathlib import Path
import struct
from typing import Any

from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.manifest import RunConfig
from trapdojo.core.wire import EpochScope
from trapdojo.generator.raw_packet import _checksum
from trapdojo.generator.sources import SourcePool
from trapdojo.sink.extractor import ExpectedIdentity, RejectedDatagram, extract_identity
from trapdojo.sink.gap_tracker import GapTracker


def _read_exact(source, length: int) -> bytes:
    value = source.read(length)
    if len(value) != length:
        raise ValueError("truncated pcap file")
    return value


def validate_pcap(
    path: Path, token: bytes, config: RunConfig,
    ledgers: dict[tuple[int, int, int], SuccessfulSequenceLedger],
    source_ports: list[int],
) -> dict[str, Any]:
    """Validate headers, checksums, identities and exact accepted sequences."""
    expected = ExpectedIdentity(
        token, frozenset((1, stream) for stream in range(config.workers)),
        frozenset(epoch.epoch_id for epoch in config.epochs),
        max(epoch.rate_tps * epoch.duration_s for epoch in config.epochs) + 1024,
    )
    trackers: dict[tuple[int, int, int], GapTracker] = {}
    timestamps: dict[tuple[int, int, int], tuple[int, int]] = {}
    pool = (SourcePool.from_lists(config.source_ips, config.approved_source_ips)
            if config.source_mode == "spoof" else None)
    total = foreign = 0
    with path.open("rb") as source:
        header = _read_exact(source, 24)
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError("pcap must use the classic pcap format, not pcapng")
        nanosecond_timestamps = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHiIII", header[4:])
        if (major, minor) != (2, 4) or not 1 <= snaplen <= 16_777_216 or linktype not in (1, 101, 228):
            raise ValueError("unsupported pcap version, snaplen or link type")
        while True:
            record = source.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError("truncated pcap record header")
            seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
            fraction_limit = 1_000_000_000 if nanosecond_timestamps else 1_000_000
            if fraction >= fraction_limit:
                raise ValueError("invalid pcap timestamp")
            timestamp_ns = seconds * 1_000_000_000 + fraction * (1 if nanosecond_timestamps else 1000)
            if captured > snaplen or captured > original:
                raise ValueError("invalid pcap record length")
            frame = _read_exact(source, captured)
            if captured != original:
                raise ValueError("pcap contains truncated packets; increase the capture snaplen")
            if linktype == 1:
                if len(frame) < 14:
                    raise ValueError("truncated Ethernet frame")
                protocol = int.from_bytes(frame[12:14], "big")
                offset = 14
                while protocol in (0x8100, 0x88a8):
                    if len(frame) < offset + 4:
                        raise ValueError("truncated VLAN header")
                    protocol = int.from_bytes(frame[offset + 2:offset + 4], "big")
                    offset += 4
                if protocol != 0x0800:
                    continue
                frame = frame[offset:]
            if len(frame) < 20 or frame[0] >> 4 != 4:
                continue
            ihl = (frame[0] & 15) * 4
            if ihl < 20 or len(frame) < ihl:
                raise ValueError("invalid captured IPv4 header")
            ip_length = int.from_bytes(frame[2:4], "big")
            if ip_length < ihl or ip_length > len(frame):
                raise ValueError("invalid captured IPv4 length")
            if frame[9] != 17 or str(ipaddress.IPv4Address(frame[16:20])) != config.target_ip:
                continue
            if int.from_bytes(frame[6:8], "big") & 0x3fff:
                raise ValueError("fragmented UDP traffic was captured")
            if not int.from_bytes(frame[6:8], "big") & 0x4000:
                raise ValueError("captured IPv4 datagram has the DF bit unset")
            if _checksum(frame[:ihl]) != 0:
                raise ValueError("captured IPv4 checksum is invalid")
            udp = frame[ihl:ip_length]
            if len(udp) < 8:
                raise ValueError("truncated UDP header")
            source_port, destination_port, udp_length, udp_checksum = struct.unpack("!HHHH", udp[:8])
            if destination_port != config.target_port:
                continue
            if udp_length != len(udp) or udp_checksum == 0:
                raise ValueError("invalid UDP length or missing checksum")
            pseudo = frame[12:20] + b"\x00\x11" + struct.pack("!H", udp_length)
            if _checksum(pseudo + udp) != 0:
                raise ValueError("captured UDP checksum is invalid; check NIC offloads")
            try:
                identity = extract_identity(udp[8:], expected)
            except RejectedDatagram as exc:
                if exc.reason in ("wrong_run", "missing_identity"):
                    foreign += 1
                    continue
                raise ValueError(f"captured target traffic has invalid identity: {exc.reason}") from exc
            if pool is not None and ipaddress.IPv4Address(frame[12:16]) != pool.select(identity.seq):
                raise ValueError("captured spoofed source does not match the approved sequence mapping")
            if pool is None and str(ipaddress.IPv4Address(frame[12:16])) != config.generator_ip:
                raise ValueError("captured source does not match the generator inventory address")
            if source_port != source_ports[identity.stream_id]:
                raise ValueError("captured source port does not match the run manifest")
            key = identity.generator_id, identity.stream_id, identity.epoch_id
            if key in timestamps:
                first, previous = timestamps[key]
                if timestamp_ns < previous:
                    raise ValueError("pcap timestamps moved backwards within a stream")
                timestamps[key] = first, timestamp_ns
            else:
                timestamps[key] = timestamp_ns, timestamp_ns
            if key not in trackers:
                trackers[key] = GapTracker(key[0], key[1], EpochScope(token, key[2]))
            trackers[key].record(identity)
            total += 1
    results = []
    for key, ledger in sorted(ledgers.items()):
        tracker = trackers.get(key, GapTracker(key[0], key[1], EpochScope(token, key[2])))
        comparison = tracker.reconcile(ledger, generator_id=key[0])
        if (comparison["missing_sequences"] or comparison["duplicate_datagrams"]
                or comparison["unexpected_datagrams"]):
            raise ValueError(f"pcap does not match generator ledger for stream {key[1]} epoch {key[2]}")
        first, last = timestamps.get(key, (0, 0))
        captured_rate = ((comparison["datagrams_received"] - 1) * 1e9 / (last - first)
                         if comparison["datagrams_received"] > 1 and last > first else None)
        results.append({"stream_id": key[1], "epoch_id": key[2],
                        "capture_span_ns": last - first if key in timestamps else None,
                        "captured_rate_tps": captured_rate, **comparison})
    if set(trackers) - set(ledgers):
        raise ValueError("pcap contains identities absent from generator ledgers")
    return {"path": str(path), "validated_datagrams": total, "foreign_datagrams": foreign,
            "streams": results}
