"""Strict, self-contained lab routing profiles; no production configuration inheritance."""

import ipaddress
import math
import os
import threading
from pathlib import Path

from .config import absolute_path
from .storage import open_private, parse_metadata


class ReplayError(ValueError):
    """An actionable replay diagnostic containing no payload or credential values."""


def read_profile(path: Path) -> dict:
    """Read an owned, private profile without following a symbolic link."""
    descriptor = open_private(absolute_path(str(path)), os.O_RDONLY)
    with os.fdopen(descriptor, "rb") as stream:
        return validate_profile(parse_metadata(stream.read(65537), 65536))


def validate_profile(value: dict) -> dict:
    """Validate every route, including unused redirections, before allowing replay."""
    defaults = {
        "blocked_ips": [], "blocked_traps": [], "blocked_dest": [],
        "redirected_ips": {}, "redirected_oids": {}, "redirected_destinations": {},
        "sources": [], "ports": [], "rate": 50, "timing": "compressed",
        "max_gap_seconds": 1, "credentials_file": None,
    }
    required = {"schema_version", "environment", "destinations", "allowlist"}
    if set(value) - required - set(defaults) or not required <= set(value):
        raise ValueError("Lab profile has missing or unsupported fields")
    result = defaults | value
    if type(result["schema_version"]) is not int or result["schema_version"] != 1:
        raise ValueError("Lab profile requires schema_version 1")
    if result["environment"] != "lab":
        raise ValueError("Replay requires an explicit environment: lab profile")

    def endpoints(items: object) -> list[list]:
        if not isinstance(items, list) or len(items) > 256:
            raise ValueError("Lab destinations must be bounded lists of [IPv4, port] pairs")
        for item in items:
            if (
                not isinstance(item, list) or len(item) != 2
                or not isinstance(item[0], str) or type(item[1]) is not int
                or not 1 <= item[1] <= 65535
            ):
                raise ValueError("Invalid lab destination; use [IPv4, port]")
            try:
                address = ipaddress.IPv4Address(item[0])
            except ipaddress.AddressValueError:
                raise ValueError("Lab destinations must be numeric IPv4 addresses") from None
            if str(address) != item[0] or address.is_multicast or address.is_unspecified:
                raise ValueError("Lab destinations must be canonical unicast IPv4 addresses")
        return items

    allowlist = {tuple(item) for item in endpoints(result["allowlist"])}
    if not allowlist or not endpoints(result["destinations"]):
        raise ValueError("Specify nonempty lab destinations and an explicit destination allowlist")
    routes = result["redirected_destinations"]
    if (
        not isinstance(routes, dict) or len(routes) > 128
        or any(not isinstance(tag, str) or not tag or len(tag) > 64 for tag in routes)
    ):
        raise ValueError("Invalid lab redirection tags")
    if any(not endpoints(group) for group in routes.values()):
        raise ValueError("Every lab redirection tag requires at least one destination")
    groups = [result["destinations"], result["blocked_dest"], *routes.values()]
    for group in groups:
        if any(tuple(item) not in allowlist for item in endpoints(group)):
            raise ValueError("A normal, blocked or redirection destination is outside the lab allowlist")
    for key in ("blocked_ips", "sources"):
        items = result[key]
        if not isinstance(items, list) or len(items) > 128:
            raise ValueError("Lab source/block filters must be bounded IPv4/CIDR lists")
        try:
            if any(not isinstance(item, str) for item in items):
                raise ValueError
            result[key] = [str(ipaddress.IPv4Network(item, strict=False)) for item in items]
        except ValueError:
            raise ValueError("Invalid IPv4/CIDR lab filter") from None
    for key in ("redirected_ips", "redirected_oids"):
        items = result[key]
        if (
            not isinstance(items, dict) or len(items) > 128
            or any(not isinstance(tag, str) or tag not in routes for tag in items.values())
        ):
            raise ValueError("Every lab redirection must reference a configured destination tag")
        if key == "redirected_ips":
            try:
                result[key] = {
                    str(ipaddress.IPv4Network(source, strict=False)): tag
                    for source, tag in items.items()
                }
            except (ValueError, TypeError):
                raise ValueError("Invalid lab redirection IPv4/CIDR") from None
            if len(result[key]) != len(items):
                raise ValueError("Equivalent lab redirection CIDRs must not have conflicting entries")
    oids = result["blocked_traps"]
    if not isinstance(oids, list) or len(oids) > 1024:
        raise ValueError("blocked_traps must be a bounded numeric OID list")
    for name in [*oids, *result["redirected_oids"]]:
        try:
            parts = name.split(".")
            numbers = [int(part) for part in parts]
            valid = (
                2 <= len(parts) <= 128 and all(str(n) == p for n, p in zip(numbers, parts))
                and 0 <= numbers[0] <= 2 and 0 <= numbers[1] <= (39 if numbers[0] < 2 else 4294967295)
                and all(0 <= number <= 4294967295 for number in numbers)
            )
        except (AttributeError, ValueError):
            valid = False
        if not valid:
            raise ValueError("Lab OID filters must use numeric dotted OIDs")
    ports = result["ports"]
    if (
        not isinstance(ports, list) or len(ports) > 64
        or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
    ):
        raise ValueError("Lab ports must be integers in 1-65535")
    for key, low, high in (("rate", 0, 10000), ("max_gap_seconds", -1, 3600)):
        number = result[key]
        if type(number) not in (int, float) or not low < number <= high or not math.isfinite(number):
            raise ValueError(f"Invalid lab profile {key}")
        if key == "rate" and number < 1 / threading.TIMEOUT_MAX:
            raise ValueError("Lab rate produces an unsupported playback interval")
    if result["timing"] not in ("original", "compressed"):
        raise ValueError("Lab timing must be original or compressed")
    if result["credentials_file"] is not None:
        if not isinstance(result["credentials_file"], str):
            raise ValueError("credentials_file must be an absolute encrypted-store path")
        result["credentials_file"] = str(absolute_path(result["credentials_file"]))
    return result


def routing_config(profile: dict) -> dict:
    """Build the existing pipeline's routing shape exclusively from the lab snapshot."""
    return {
        "destinations": profile["destinations"],
        "blocked_dest": profile["blocked_dest"],
        "blocked_ips": set(),
        "blocked_ip_ranges": [ipaddress.IPv4Network(item) for item in profile["blocked_ips"]],
        "blocked_traps": set(profile["blocked_traps"]),
        "redirected_ips": {},
        "redirected_ip_ranges": [
            (ipaddress.IPv4Network(source), tag) for source, tag in profile["redirected_ips"].items()
        ],
        "redirected_oids": profile["redirected_oids"],
        "redirected_destinations": profile["redirected_destinations"],
    }
