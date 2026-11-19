"""Verified session inspection and explicit, node-local retention management."""

import ipaddress
import json
import logging
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

from .config import CaptureConfig
from .inspection import MAX_INDEX_BYTES, build_index
from .storage import CaptureBusy, TERMINAL_STATES, SessionStore, atomic_write

logger = logging.getLogger("trapninja")
SEGMENT_NAME = re.compile(r"packets-[0-9]{6}\.pcap")
MANIFEST_FIELDS = frozenset(
    {
        "schema_version",
        "application_version",
        "capture_host",
        "id",
        "name",
        "purpose",
        "state",
        "quality",
        "created_at",
        "started_at",
        "stopped_at",
        "interface",
        "sources",
        "ports",
        "duration_seconds",
        "max_session_bytes",
        "bytes_recorded",
        "packets_recorded",
        "truncated_packets",
        "backend_dropped",
        "failures",
        "stop_reason",
        "segments",
        "pinned",
        "origin_id",
        "imported_at",
    }
)


def timestamp(value: object) -> datetime:
    """Require a bounded, timezone-aware ISO timestamp."""
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("Capture timestamp must be timezone-aware ISO text")
    try:
        result = datetime.fromisoformat(value)
        if result.utcoffset() is None:
            raise ValueError("Missing timezone")
        return result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Capture timestamp must be valid timezone-aware ISO text") from None


def validate_manifest(value: object, max_bytes: int) -> dict:
    """Validate schema and bounded display/path fields without trusting imported metadata."""
    if not isinstance(value, dict) or set(value) - MANIFEST_FIELDS:
        raise ValueError("Unsupported capture manifest fields/schema")
    required = MANIFEST_FIELDS - {"pinned", "origin_id", "imported_at"}
    if (
        not required <= set(value)
        or type(value["schema_version"]) is not int
        or value["schema_version"] != 1
    ):
        raise ValueError("Incomplete or unsupported capture manifest schema")
    for key in ("id", "origin_id"):
        if key in value and (
            not isinstance(value[key], str) or str(UUID(value[key])) != value[key]
        ):
            raise ValueError("Capture manifest IDs must be canonical UUIDs")
    for key, limit in (
        ("name", 120),
        ("purpose", 1024),
        ("capture_host", 255),
        ("application_version", 64),
        ("interface", 64),
        ("stop_reason", 64),
    ):
        text = value[key]
        if text is None and key == "stop_reason":
            continue
        if (
            not isinstance(text, str)
            or len(text) > limit
            or any(not char.isprintable() for char in text)
        ):
            raise ValueError(f"Invalid capture manifest {key}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,119}", value["name"]):
        raise ValueError("Invalid capture manifest name")
    if (
        not isinstance(value["state"], str)
        or not isinstance(value["quality"], str)
        or value["state"] not in TERMINAL_STATES
        or value["quality"]
        not in {
            "loss_unknown",
            "loss_detected",
            "no_reported_loss",
        }
    ):
        raise ValueError("Capture must be terminal before inspection or management")
    if type(value.get("pinned", False)) is not bool:
        raise ValueError("Capture pinned must be a boolean")
    for key in ("created_at", "started_at", "stopped_at", "imported_at"):
        if key in value and value[key] is not None:
            timestamp(value[key])
    timestamp(value["created_at"])
    if "imported_at" in value:
        timestamp(value["imported_at"])
    if value["state"] == "complete":
        if value["stopped_at"] is None:
            raise ValueError("Completed capture requires a stop timestamp")
        if timestamp(value["stopped_at"]) < timestamp(value["created_at"]):
            raise ValueError("Capture stop time precedes creation")
    for key in (
        "bytes_recorded",
        "packets_recorded",
        "truncated_packets",
        "failures",
        "max_session_bytes",
    ):
        if type(value[key]) is not int or not 0 <= value[key] <= 2**63 - 1:
            raise ValueError(f"Invalid capture manifest {key}")
    if value["backend_dropped"] is not None and (
        type(value["backend_dropped"]) is not int or not 0 <= value["backend_dropped"] <= 2**63 - 1
    ):
        raise ValueError("Invalid capture backend drop count")
    duration = value["duration_seconds"]
    if type(duration) not in (int, float) or not 0 < duration <= 31536000:
        raise ValueError("Invalid capture duration")
    sources, ports = value["sources"], value["ports"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 128:
        raise ValueError("Invalid capture sources")
    for source in sources:
        if not isinstance(source, str) or len(source) > 32:
            raise ValueError("Invalid capture IPv4 source")
        try:
            network = ipaddress.ip_network(source, strict=False)
        except ValueError:
            raise ValueError("Invalid capture IPv4 source") from None
        if network.version != 4:
            raise ValueError("Invalid capture IPv4 source")
    if (
        not isinstance(ports, list)
        or not 1 <= len(ports) <= 64
        or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
    ):
        raise ValueError("Invalid capture ports")
    segments = value["segments"]
    if not isinstance(segments, list) or len(segments) > 64:
        raise ValueError("Capture supports at most 64 segments")
    names = set()
    size = 0
    for segment in segments:
        if not isinstance(segment, dict) or set(segment) != {"filename", "bytes", "sha256"}:
            raise ValueError("Invalid capture segment schema")
        name, length, digest = segment["filename"], segment["bytes"], segment["sha256"]
        if not isinstance(name, str) or not SEGMENT_NAME.fullmatch(name) or name in names:
            raise ValueError("Invalid or duplicate capture segment filename")
        if type(length) is not int or not 24 <= length <= max_bytes:
            raise ValueError("Capture segment exceeds the local byte budget")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid capture segment checksum")
        names.add(name)
        size += length
    if size > max_bytes or (
        value["state"] == "complete"
        and (not segments or size != value["bytes_recorded"] or size > value["max_session_bytes"])
    ):
        raise ValueError("Capture segments do not match the declared/local byte budget")
    return value


def verified_index(directory: Path, manifest: dict) -> dict:
    """Verify finalized bytes before deriving a fresh, credential-free index."""
    if manifest["state"] != "complete":
        raise ValueError("Only completed captures can be inspected/exported; use capture status")
    for segment in manifest["segments"]:
        path = directory / segment["filename"]
        if (
            path.lstat().st_size != segment["bytes"]
            or SessionStore.checksum(path) != segment["sha256"]
        ):
            raise ValueError(
                "Capture segment size/checksum mismatch; preserve and investigate the session"
            )
    index = build_index(directory, manifest)
    if (
        index["frames"] != manifest["packets_recorded"]
        or index["truncated_frames"] != manifest["truncated_packets"]
    ):
        raise ValueError("Capture frame counts do not match the manifest")
    return index


def save_index(directory: Path, index: dict) -> None:
    """Atomically publish a bounded summary without payload bytes or credentials."""
    content = json.dumps(index, indent=2) + "\n"
    if len(content.encode("utf-8")) > MAX_INDEX_BYTES:
        raise ValueError("Capture summary exceeds the index size limit")
    atomic_write(directory / "index.json", content)


class Catalogue:
    """Serialize management locally, while protecting each active controller's session lock."""

    def __init__(self, config: CaptureConfig) -> None:
        self.config = config
        self.store = SessionStore(config.storage_root)

    def manifest(self, session_id: str) -> dict:
        """Return validated terminal metadata under the caller's management/controller locks."""
        manifest = self.store._read_manifest(self.store.session_path(session_id))
        if isinstance(manifest.get("state"), str) and manifest["state"] in {
            "starting",
            "recording",
            "stopping",
            "finalizing",
        }:
            # The caller owns controller.lock, proving the recorded controller is absent.
            manifest.update(state="interrupted", stop_reason="controller_missing")
            logger.warning("Capture session %s has no running controller", session_id)
        return validate_manifest(manifest, self.config.max_session_bytes)

    def show(self, session_id: str) -> dict:
        """Verify and index a completed session, leaving packet data unchanged."""
        directory = self.store.session_path(session_id)
        with (
            self.store.lock(self.store.root / ".management.lock"),
            self.store.lock(directory / "controller.lock"),
        ):
            manifest = self.manifest(session_id)
            index = verified_index(directory, manifest)
            save_index(directory, index)
            if any(
                index[key]
                for key in (
                    "malformed_frames",
                    "malformed_snmp",
                    "fragment_frames",
                    "other_device_frames",
                    "other_oid_notifications",
                )
            ):
                logger.warning(
                    "Capture session %s inspection has excluded/unclassified data; inspect summary counts",
                    session_id,
                )
            return {"manifest": manifest, "index": index}

    def pin(self, session_id: str, pinned: bool) -> dict:
        """Set a local retention pin without modifying captured bytes."""
        directory = self.store.session_path(session_id)
        with (
            self.store.lock(self.store.root / ".management.lock"),
            self.store.lock(directory / "controller.lock"),
        ):
            manifest = self.manifest(session_id)
            manifest["pinned"] = pinned
            self.store.save(manifest)
            return manifest

    def _delete(self, session_id: str) -> dict:
        directory = self.store.session_path(session_id)
        with self.store.lock(directory / "controller.lock"):
            manifest = self.manifest(session_id)
            if manifest.get("pinned", False):
                raise ValueError("Capture is pinned; explicitly unpin it before deletion")
            entries = list(directory.iterdir())
            for path in entries:
                if not (
                    path.name in {"manifest.json", "index.json", "controller.lock", "stop.request"}
                    or re.fullmatch(r"packets-[0-9]{6}\.pcap(?:\.partial)?", path.name)
                ) or not stat.S_ISREG(path.lstat().st_mode):
                    raise ValueError(
                        "Unexpected capture directory entry; inspect it before deletion"
                    )
            for path in sorted(entries, key=lambda item: item.name == "manifest.json"):
                path.unlink()
            directory.rmdir()
            logger.info("Deleted capture session %s", session_id)
            return {"id": session_id, "deleted": True}

    def delete(self, session_id: str, confirmed: bool) -> dict:
        """Delete only the explicitly confirmed, unpinned, inactive UUID directory."""
        if not confirmed:
            raise ValueError("Deletion requires confirmation; review the session and pass --yes")
        with self.store.lock(self.store.root / ".management.lock"):
            return self._delete(session_id)

    def prune(self, apply: bool = False, confirmed: bool = False) -> dict:
        """Preview age-based candidates; apply only when explicitly confirmed, never in background."""
        if apply and not confirmed:
            raise ValueError("Pruning requires confirmation; preview first, then use --apply --yes")
        with self.store.lock(self.store.root / ".management.lock"):
            candidates = []
            if self.config.retention_days:
                cutoff = datetime.now(timezone.utc) - timedelta(days=self.config.retention_days)
                for item in self.store.list_sessions():
                    if type(item.get("pinned", False)) is not bool:
                        raise ValueError("Capture pinned must be a boolean")
                    if item.get("state") not in TERMINAL_STATES or item.get("pinned", False):
                        continue
                    directory = self.store.session_path(item["id"])
                    try:
                        with self.store.lock(directory / "controller.lock"):
                            manifest = self.manifest(item["id"])
                            # Preserve failed/interrupted evidence until explicit per-session deletion.
                            if manifest["state"] != "complete":
                                continue
                            age = timestamp(manifest.get("imported_at", manifest["stopped_at"]))
                            if age <= cutoff:
                                candidates.append(manifest["id"])
                    except CaptureBusy:
                        logger.info(
                            "Skipping controller-owned capture session %s during prune", item["id"]
                        )
            deleted = [self._delete(session_id)["id"] for session_id in candidates] if apply else []
            return {
                "retention_days": self.config.retention_days,
                "candidates": candidates,
                "deleted": deleted,
                "applied": apply,
            }
