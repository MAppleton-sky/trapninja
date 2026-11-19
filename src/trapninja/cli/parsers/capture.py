"""Hierarchical commands for independent passive capture sessions."""

import argparse
import re

from .base import TrapNinjaHelpFormatter


def duration_seconds(value: str) -> float:
    """Parse a positive duration with optional seconds/minutes/hours suffix."""
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([smh]?)", value)
    if not match:
        raise argparse.ArgumentTypeError("Use a positive duration such as 30m or 4h")
    result = float(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]
    if not 0 < result <= 31536000:
        raise argparse.ArgumentTypeError("Duration must be positive and no longer than one year")
    return result


def capture_ports(value: str) -> tuple[int, ...]:
    """Parse comma-separated destination ports without permitting filter injection."""
    if not re.fullmatch(r"[0-9]+(?:,[0-9]+)*", value):
        raise argparse.ArgumentTypeError("Use comma-separated UDP ports such as 162,1162")
    result = tuple(int(item) for item in value.split(","))
    if any(not 1 <= port <= 65535 or port == 10162 for port in result) or len(result) > 64:
        raise argparse.ArgumentTypeError("Use 1-64 ports in 1-65535, excluding source port 10162")
    return result


def add_capture_subcommands(subparsers: argparse._SubParsersAction) -> None:
    """Register foreground start and node-local, cooperative management."""
    parser = subparsers.add_parser(
        "capture",
        help="Record named device-test trap sessions",
        description="Passive foreground recorder; does not change live forwarding or HA.",
        formatter_class=TrapNinjaHelpFormatter,
    )
    parser.set_defaults(command_category="capture")
    commands = parser.add_subparsers(dest="command", metavar="<command>")
    start = commands.add_parser(
        "start", help="Record in foreground; use systemd for unattended use"
    )
    start.add_argument("--name", required=True, help="Short human-readable scenario name")
    start.add_argument("--purpose", default="", help="Test purpose; never include credentials")
    start.add_argument(
        "--source", action="append", required=True, help="IPv4 address/CIDR; repeatable"
    )
    start.add_argument(
        "--interface",
        dest="capture_interface",
        required=True,
        help="Concrete ingress interface (not 'any')",
    )
    start.add_argument(
        "--ports",
        dest="capture_ports",
        type=capture_ports,
        default=(162,),
        help="UDP ports (default: 162)",
    )
    start.add_argument(
        "--duration", required=True, type=duration_seconds, help="Maximum period, e.g. 4h"
    )
    for action in ("stop", "status"):
        command = commands.add_parser(action, help=f"{action.title()} a capture session by ID")
        command.add_argument("session_id")
    commands.add_parser("list", help="List node-local recordings")
    commands.add_parser("show", help="Verify and inspect a completed capture").add_argument(
        "session_id"
    )
    export = commands.add_parser(
        "export", help="Export a verified, private uncompressed tar archive"
    )
    export.add_argument("session_id")
    export.add_argument(
        "--output", required=True, help="New absolute path in a private 0700 directory"
    )
    commands.add_parser("import", help="Validate and register a private tar archive").add_argument(
        "archive"
    )
    delete = commands.add_parser("delete", help="Delete one unpinned inactive recording")
    delete.add_argument("session_id")
    delete.add_argument("--yes", action="store_true", help="Confirm irreversible deletion")
    for action in ("pin", "unpin"):
        commands.add_parser(
            action, help=f"{action.title()} a recording for retention"
        ).add_argument("session_id")
    prune = commands.add_parser(
        "prune", help="Preview expired captures; retention is disabled by default"
    )
    prune.add_argument(
        "--apply", action="store_true", help="Delete preview candidates rather than just list them"
    )
    prune.add_argument(
        "--yes", action="store_true", help="Confirm irreversible pruning with --apply"
    )
    commands.add_parser("help", help="Show capture command help")
