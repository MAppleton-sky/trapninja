"""Validated configuration and selectors for passive capture sessions."""

import ipaddress
import json
import math
import re
import socket
from dataclasses import dataclass, fields
from pathlib import Path

from ..core.constants import FORWARD_SOURCE_PORT


def absolute_path(value: str) -> Path:
    """Reject relative/traversal paths before canonicalizing a configured directory."""
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Capture paths must be absolute and contain no '..' components")
    if path.is_symlink():
        raise ValueError("Capture directories must not be symbolic links")
    return path.resolve()


@dataclass(frozen=True)
class CaptureConfig:
    """Resource limits for an explicitly started, foreground recorder."""

    storage_root: str = "/var/lib/trapninja/captures"
    metrics_directory: str = "/var/log/trapninja/metrics"
    max_duration_seconds: int = 14400
    max_session_bytes: int = 1073741824
    min_free_bytes: int = 2147483648
    permitted_interfaces: tuple[str, ...] = ()
    retention_days: int = 0

    def __post_init__(self) -> None:
        for value in (self.storage_root, self.metrics_directory):
            if not isinstance(value, str):
                raise ValueError("Capture directories must be strings")
            absolute_path(value)
        storage = absolute_path(self.storage_root)
        metrics = absolute_path(self.metrics_directory)
        if storage.is_relative_to(metrics) or metrics.is_relative_to(storage):
            raise ValueError("Capture storage and metrics directories must not overlap")
        for name in ("max_duration_seconds", "max_session_bytes", "min_free_bytes"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_session_bytes < 24:
            raise ValueError("max_session_bytes must hold at least a 24-byte pcap header")
        if type(self.retention_days) is not int or not 0 <= self.retention_days <= 36500:
            raise ValueError("retention_days must be an integer from 0 to 36500; 0 disables expiry")
        if not isinstance(self.permitted_interfaces, (tuple, list)) or any(
            not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", item)
            for item in self.permitted_interfaces
        ):
            raise ValueError("permitted_interfaces must be a list of interface names")

    @classmethod
    def load(cls, config_dir: Path) -> "CaptureConfig":
        """Load the optional file; invalid existing configuration always fails."""
        path = config_dir / "capture_sessions.json"
        if path.is_symlink():
            raise ValueError("capture_sessions.json must not be a symbolic link")
        if not path.exists():
            return cls()
        if path.stat().st_size > 65536:
            raise ValueError("capture_sessions.json exceeds 64 KiB")
        with path.open(encoding="utf-8") as stream:
            data = json.load(stream)
        if not isinstance(data, dict):
            raise ValueError("capture_sessions.json must contain a JSON object")
        known = {item.name for item in fields(cls)}
        unknown = set(data) - known - {"_comment"}
        if unknown:
            raise ValueError(f"Unknown capture configuration fields: {', '.join(sorted(unknown))}")
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclass(frozen=True)
class CaptureRequest:
    """Validated IPv4 selectors and the requested test period."""

    name: str
    sources: tuple[str, ...]
    interface: str
    ports: tuple[int, ...]
    duration_seconds: float
    purpose: str = ""

    def validate(self, config: CaptureConfig) -> None:
        """Reject unsafe/unsupported values before any recorder is launched."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,119}", self.name):
            raise ValueError("Capture name must be 1-120 letters, digits, spaces, '.', '_' or '-'")
        if len(self.purpose) > 1024 or any(ord(char) < 32 for char in self.purpose):
            raise ValueError("Capture purpose must be printable text of at most 1024 characters")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", self.interface):
            raise ValueError("Specify a single valid capture interface, not 'any'")
        if self.interface == "any":
            raise ValueError("Select a concrete interface, not 'any'")
        if config.permitted_interfaces and self.interface not in config.permitted_interfaces:
            raise ValueError("Interface is not allowed by capture_sessions.json")
        if self.interface not in {name for _, name in socket.if_nameindex()}:
            raise ValueError("Capture interface does not exist on this host")
        if not self.sources or len(self.sources) > 128:
            raise ValueError("Specify between 1 and 128 IPv4 source IPs/CIDRs")
        for source in self.sources:
            if ipaddress.ip_network(source, strict=False).version != 4:
                raise ValueError("Capture sessions currently support IPv4 sources only")
        if (
            not self.ports
            or len(self.ports) > 64
            or any(
                type(port) is not int or not 1 <= port <= 65535 or port == FORWARD_SOURCE_PORT
                for port in self.ports
            )
        ):
            raise ValueError("Specify 1-64 UDP ports in 1-65535, excluding forwarding port 10162")
        if not math.isfinite(self.duration_seconds) or not (
            0 < self.duration_seconds <= config.max_duration_seconds
        ):
            raise ValueError(
                f"Duration must be positive and at most {config.max_duration_seconds} seconds"
            )

    def packet_filter(self) -> str:
        """Include non-initial fragments and untagged/single/double VLAN frames."""
        sources = " or ".join(
            f"src net {ipaddress.IPv4Network(source, strict=False)}" for source in self.sources
        )
        ports = " or ".join(f"dst port {port}" for port in sorted(set(self.ports)))
        # Fragment capture is deliberately broader: later fragments have no UDP header.
        base = (
            f"(ip and ({sources}) and "
            f"((udp and ({ports}) and not src port {FORWARD_SOURCE_PORT}) "
            "or (ip[9] = 17 and (ip[6:2] & 0x3fff != 0))))"
        )
        # libpcap's vlan keyword advances offsets for subsequent branches, too.
        return f"{base} or (vlan and {base}) or (vlan and {base})"
