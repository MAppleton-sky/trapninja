"""Streaming offline capture summaries, isolated from forwarding and credential access."""

import ipaddress
import os
from pathlib import Path

from .pcap import iter_records
from .snmp import inspect_snmp
from .storage import open_private

MAX_SUMMARY_KEYS = 1024
MAX_INDEX_BYTES = 4 * 1024 * 1024


def ipv4_frame(frame: bytes, linktype: int) -> bytes | None:
    """Locate IPv4 for Ethernet/VLAN, raw IP, loopback and Linux cooked captures."""
    if linktype == 1:
        if len(frame) < 14:
            raise ValueError("Incomplete Ethernet frame")
        protocol = int.from_bytes(frame[12:14], "big")
        offset = 14
        for _ in range(2):
            if protocol not in (0x8100, 0x88A8, 0x9100):
                break
            if len(frame) < offset + 4:
                raise ValueError("Incomplete VLAN frame")
            protocol = int.from_bytes(frame[offset + 2 : offset + 4], "big")
            offset += 4
    elif linktype in (113, 276):
        offset = 16 if linktype == 113 else 20
        if len(frame) < offset:
            raise ValueError("Incomplete Linux cooked frame")
        protocol = int.from_bytes(frame[14:16] if linktype == 113 else frame[:2], "big")
    elif linktype in (0, 108):
        if len(frame) < 4:
            raise ValueError("Incomplete loopback frame")
        offset = 4
        protocol = (
            0x0800
            if (int.from_bytes(frame[:4], "big") == 2 or int.from_bytes(frame[:4], "little") == 2)
            else 0
        )
    else:
        offset, protocol = 0, 0x0800
    return frame[offset:] if protocol == 0x0800 else None


def build_index(directory: Path, manifest: dict) -> dict:
    """Summarize every frame with bounded device/OID cardinality and visible exclusions."""
    result: dict = {
        "schema_version": 1,
        "id": manifest["id"],
        "segment_sha256": {item["filename"]: item["sha256"] for item in manifest["segments"]},
        "frames": 0,
        "first_timestamp_us": None,
        "last_timestamp_us": None,
        "devices": {},
        "snmp_versions": {"v1": 0, "v2c": 0, "v3": 0, "unknown": 0},
        "trap_oids": {},
        "encrypted_v3": 0,
        "oid_unavailable": 0,
        "fragment_frames": 0,
        "truncated_frames": 0,
        "malformed_frames": 0,
        "malformed_snmp": 0,
        "non_ipv4_udp_frames": 0,
        "other_device_frames": 0,
        "other_oid_notifications": 0,
        "summary_limited": False,
    }
    for segment in manifest["segments"]:
        descriptor = open_private(directory / segment["filename"], os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as stream:
            for timestamp, frame, original, linktype in iter_records(stream):
                result["frames"] += 1
                first, last = result["first_timestamp_us"], result["last_timestamp_us"]
                result["first_timestamp_us"] = timestamp if first is None else min(first, timestamp)
                result["last_timestamp_us"] = timestamp if last is None else max(last, timestamp)
                result["truncated_frames"] += int(len(frame) < original)
                try:
                    ip = ipv4_frame(frame, linktype)
                    if ip is None:
                        result["non_ipv4_udp_frames"] += 1
                        continue
                    if len(ip) < 20 or ip[0] >> 4 != 4:
                        raise ValueError("Incomplete IPv4 header")
                    header = (ip[0] & 15) * 4
                    total = int.from_bytes(ip[2:4], "big")
                    if header < 20 or total < header or len(ip) < header:
                        raise ValueError("Invalid IPv4 lengths")
                    source = str(ipaddress.IPv4Address(ip[12:16]))
                    devices = result["devices"]
                    if source not in devices and len(devices) >= MAX_SUMMARY_KEYS:
                        result["other_device_frames"] += 1
                        result["summary_limited"] = True
                    else:
                        device = devices.setdefault(
                            source,
                            {
                                "frames": 0,
                                "first_timestamp_us": timestamp,
                                "last_timestamp_us": timestamp,
                            },
                        )
                        device["frames"] += 1
                        device["first_timestamp_us"] = min(device["first_timestamp_us"], timestamp)
                        device["last_timestamp_us"] = max(device["last_timestamp_us"], timestamp)
                    if ip[9] != 17:
                        result["non_ipv4_udp_frames"] += 1
                        continue
                    if int.from_bytes(ip[6:8], "big") & 0x3FFF:
                        result["fragment_frames"] += 1
                        continue
                    if total > len(ip) or total < header + 8:
                        raise ValueError("Incomplete IPv4 UDP datagram")
                    udp = ip[header:total]
                    length = int.from_bytes(udp[4:6], "big")
                    if length < 8 or length > len(udp):
                        raise ValueError("Invalid UDP length")
                except ValueError:
                    result["malformed_frames"] += 1
                    continue
                try:
                    version, name, encrypted = inspect_snmp(udp[8:length])
                except ValueError:
                    result["snmp_versions"]["unknown"] += 1
                    result["malformed_snmp"] += 1
                    continue
                result["snmp_versions"][version] += 1
                result["encrypted_v3"] += int(encrypted)
                if name is None:
                    result["oid_unavailable"] += 1
                elif (
                    name not in result["trap_oids"] and len(result["trap_oids"]) >= MAX_SUMMARY_KEYS
                ):
                    result["other_oid_notifications"] += 1
                    result["summary_limited"] = True
                else:
                    result["trap_oids"][name] = result["trap_oids"].get(name, 0) + 1
    return result
