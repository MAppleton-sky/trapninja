"""Build IPv4/UDP datagrams for the explicitly authorised spoofing path."""

from ipaddress import IPv4Address
import struct


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def build_ipv4_udp(
    source: IPv4Address,
    destination: IPv4Address,
    source_port: int,
    destination_port: int,
    payload: bytes,
    *,
    identification: int,
    mtu: int,
) -> bytes:
    """Encode an unfragmented IPv4 UDP datagram with both checksums."""
    if not isinstance(source, IPv4Address) or not isinstance(destination, IPv4Address):
        raise TypeError("source and destination must be IPv4Address instances")
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    for name, value in (("source_port", source_port), ("destination_port", destination_port),
                        ("identification", identification)):
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError(f"{name} must be in 1..65535")
    if type(mtu) is not int or not 28 <= mtu <= 65535:
        raise ValueError("mtu must be in 28..65535")
    total_length = 28 + len(payload)
    if total_length > mtu or total_length > 65535:
        raise ValueError("IPv4 UDP datagram exceeds the configured MTU")
    udp_length = 8 + len(payload)
    udp_header = struct.pack("!HHHH", source_port, destination_port, udp_length, 0)
    pseudo_header = struct.pack("!4s4sBBH", source.packed, destination.packed, 0, 17, udp_length)
    udp_checksum = _checksum(pseudo_header + udp_header + payload) or 0xffff
    udp_header = struct.pack("!HHHH", source_port, destination_port, udp_length, udp_checksum)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, identification, 0x4000, 64, 17, 0,
        source.packed, destination.packed,
    )
    ip_checksum = _checksum(ip_header)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, identification, 0x4000, 64, 17,
        ip_checksum, source.packed, destination.packed,
    )
    return ip_header + udp_header + payload
