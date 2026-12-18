"""Verify the R1 source safety and raw-wire primitives without sending traffic."""

from ipaddress import IPv4Address
import struct

import pytest

from trapdojo.generator.raw_packet import build_ipv4_udp
from trapdojo.generator.sources import SourcePool


def checksum(data):
    """Compute an independent one's-complement checksum for test verification."""
    total = sum(int.from_bytes(data[index:index + 2].ljust(2, b"\x00"), "big")
                for index in range(0, len(data), 2))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def test_source_pool_restricts_to_approved_individual_ips_and_cycles():
    pool = SourcePool.from_lists(
        ["192.0.2.1", "192.0.2.5"], ["192.0.2.1", "192.0.2.5", "192.0.2.6"],
    )
    assert [str(pool.select(i)) for i in range(1, 5)] == [
        "192.0.2.1", "192.0.2.5", "192.0.2.1", "192.0.2.5",
    ]
    with pytest.raises(ValueError, match="not in approved"):
        SourcePool.from_lists(["192.0.2.2"], ["192.0.2.1"])


@pytest.mark.parametrize("requested", [
    [], ["192.0.2.0/24"], ["192.0.2.1", "192.0.2.1"], ["127.0.0.1"],
    ["0.0.0.0"], ["224.0.0.1"], ["255.255.255.255"], ["::1"], [123],
])
def test_source_pool_rejects_invalid_or_unusable_sources(requested):
    with pytest.raises(ValueError):
        SourcePool.from_lists(requested, ["192.0.2.1"])


def test_source_pool_does_not_allow_empty_or_malformed_approval():
    for approved in ([], "192.0.2.1", ["192.0.2.1/32"]):
        with pytest.raises(ValueError):
            SourcePool.from_lists(["192.0.2.1"], approved)
    with pytest.raises(ValueError):
        SourcePool.from_lists(["192.0.2.1"], ["192.0.2.1"]).select(0)
    with pytest.raises(ValueError):
        SourcePool((), ())
    with pytest.raises(ValueError, match="not in approved"):
        SourcePool((IPv4Address("192.0.2.1"),), (IPv4Address("192.0.2.2"),))


@pytest.mark.parametrize("payload", [b"", b"x", b"test payload"])
def test_ipv4_udp_packet_has_valid_lengths_df_and_checksums(payload):
    source, destination = IPv4Address("192.0.2.1"), IPv4Address("198.51.100.2")
    packet = build_ipv4_udp(source, destination, 4567, 162, payload,
                            identification=123, mtu=1500)
    version, _, length, identification, flags, ttl, protocol, _, src, dst = (
        struct.unpack("!BBHHHBBH4s4s", packet[:20])
    )
    src_port, dst_port, udp_length, udp_checksum = struct.unpack("!HHHH", packet[20:28])
    assert (version, length, identification, flags, ttl, protocol) == (
        0x45, len(packet), 123, 0x4000, 64, 17,
    )
    assert (src, dst, src_port, dst_port, udp_length) == (
        source.packed, destination.packed, 4567, 162, len(payload) + 8,
    )
    assert udp_checksum != 0
    assert checksum(packet[:20]) == 0
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, 17, udp_length)
    assert checksum(pseudo + packet[20:]) == 0
    assert packet[28:] == payload


def test_ipv4_udp_packet_rejects_oversize_and_invalid_fields():
    source, destination = IPv4Address("192.0.2.1"), IPv4Address("198.51.100.2")
    with pytest.raises(ValueError, match="MTU"):
        build_ipv4_udp(source, destination, 1, 162, b"a" * 1473,
                       identification=1, mtu=1500)
    for src_port, dst_port, identification in [(0, 162, 1), (1, 65536, 1), (1, 162, 0)]:
        with pytest.raises(ValueError):
            build_ipv4_udp(source, destination, src_port, dst_port, b"",
                           identification=identification, mtu=1500)


def test_zero_udp_checksum_is_transmitted_as_all_ones():
    source, destination = IPv4Address("192.0.2.1"), IPv4Address("198.51.100.2")
    payload = (4864).to_bytes(2, "big")
    pseudo = struct.pack("!4s4sBBH", source.packed, destination.packed, 0, 17, 10)
    assert checksum(pseudo + struct.pack("!HHHH", 1, 162, 10, 0) + payload) == 0
    packet = build_ipv4_udp(source, destination, 1, 162, payload,
                            identification=1, mtu=1500)
    assert packet[26:28] == b"\xff\xff"
