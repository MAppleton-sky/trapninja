"""Bounded incremental pcap framing; packet bodies remain opaque."""

import struct
from typing import BinaryIO, Iterator

MAX_SNAPLEN = 262144


def parse_header(header: bytes) -> tuple[str, int, int]:
    """Validate a classic microsecond pcap header and return byte order, snaplen and DLT."""
    if len(header) != 24 or header[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise ValueError("Recorder did not provide supported microsecond pcap")
    endian = "<" if header[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHiIII", header[4:])
    if (major, minor) != (2, 4) or not 1 <= snaplen <= MAX_SNAPLEN:
        raise ValueError("Recorder supplied an invalid pcap header")
    return endian, snaplen, linktype


def parse_record(header: bytes, endian: str, snaplen: int) -> tuple[int, int, int]:
    """Validate a bounded pcap record header without allocating its declared payload."""
    if len(header) != 16:
        raise ValueError("Incomplete pcap record header")
    seconds, micros, length, original = struct.unpack(endian + "IIII", header)
    if length > snaplen or original < length or micros >= 1000000:
        raise ValueError("Recorder supplied an invalid pcap record")
    return seconds * 1000000 + micros, length, original


def iter_records(stream: BinaryIO) -> Iterator[tuple[int, bytes, int, int]]:
    """Stream timestamp/frame/original-length/DLT tuples with bounded frame allocation."""
    endian, snaplen, linktype = parse_header(stream.read(24))
    if linktype not in {0, 1, 101, 108, 113, 276}:
        raise ValueError("Unsupported pcap link type; inspect with an approved offline tool")
    while header := stream.read(16):
        timestamp, length, original = parse_record(header, endian, snaplen)
        frame = stream.read(length)
        if len(frame) != length:
            raise ValueError("Incomplete pcap packet body")
        yield timestamp, frame, original, linktype


class CaptureLimit(Exception):
    """A complete record would exceed the configured capture-byte budget."""


class PcapSink:
    """Write whole pcap records only, enforcing the exact on-disk byte ceiling."""

    def __init__(self, stream: BinaryIO, max_bytes: int) -> None:
        self.stream = stream
        self.max_bytes = max_bytes
        self.buffer = bytearray()
        self.bytes_written = 0
        self.packets = 0
        self.truncated = 0
        self.snaplen = 0
        self.endian = "<"

    def feed(self, chunk: bytes) -> None:
        """Validate framing and write complete headers/records under the cap."""
        if len(chunk) > 65536:
            raise ValueError("Recorder read chunk exceeds 64 KiB")
        self.buffer.extend(chunk)
        if not self.snaplen:
            if len(self.buffer) < 24:
                return
            self.endian, snaplen, _ = parse_header(bytes(self.buffer[:24]))
            self.snaplen = snaplen
            self._write(24)
        while len(self.buffer) >= 16:
            _, length, original = parse_record(bytes(self.buffer[:16]), self.endian, self.snaplen)
            if self.bytes_written + 16 + length > self.max_bytes:
                raise CaptureLimit("Session byte budget reached")
            if len(self.buffer) < 16 + length:
                return
            self._write(16 + length)
            self.packets += 1
            self.truncated += int(length < original)

    def _write(self, length: int) -> None:
        if self.bytes_written + length > self.max_bytes:
            raise CaptureLimit("Session byte budget reached")
        record = bytes(self.buffer[:length])
        if self.stream.write(record) != length:
            raise OSError("Short capture-file write")
        del self.buffer[:length]
        self.bytes_written += length
