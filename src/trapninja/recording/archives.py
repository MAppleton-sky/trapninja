"""Bounded portable USTAR archives; never extract paths, links or archive permissions."""

import io
import json
import os
import shutil
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from .catalogue import Catalogue, SEGMENT_NAME, save_index, validate_manifest, verified_index
from .config import CaptureConfig, absolute_path
from .inspection import MAX_INDEX_BYTES
from .storage import SessionStore, atomic_write, open_private, parse_metadata, private_directory

MAX_MANIFEST_BYTES = 65536
MAX_ARCHIVE_MEMBERS = 66


class Archives:
    """Export verified immutable records and register validated imports under fresh local IDs."""

    def __init__(self, config: CaptureConfig) -> None:
        self.config = config
        self.catalogue = Catalogue(config)
        self.store = self.catalogue.store

    def export(self, session_id: str, output: str) -> dict:
        """Publish a new private plain tar in an existing approved private directory."""
        target = absolute_path(output)
        private_directory(target.parent)
        if target.is_relative_to(self.store.root):
            raise ValueError("Export archives outside the capture storage root")
        if target.exists():
            raise ValueError("Archive output already exists; choose a new filename")
        directory = self.store.session_path(session_id)
        temporary = target.with_name(f".{target.name}.{uuid4().hex}.tmp")
        with (
            self.store.lock(self.store.root / ".management.lock"),
            self.store.lock(directory / "controller.lock"),
        ):
            manifest = self.catalogue.manifest(session_id)
            index = verified_index(directory, manifest)
            save_index(directory, index)
            metadata = {
                "manifest.json": (json.dumps(manifest, indent=2) + "\n").encode(),
                "index.json": (json.dumps(index, indent=2) + "\n").encode(),
            }
            required = (
                sum(item["bytes"] for item in manifest["segments"]) + MAX_INDEX_BYTES + 131072
            )
            if shutil.disk_usage(target.parent).free - required < self.config.min_free_bytes:
                raise ValueError(
                    "Insufficient export disk space; free storage or review min_free_bytes"
                )
            descriptor = open_private(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    with tarfile.open(
                        fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT
                    ) as archive:
                        for name, data in metadata.items():
                            member = tarfile.TarInfo(name)
                            member.size, member.mode = len(data), 0o600
                            archive.addfile(member, io.BytesIO(data))
                        for segment in manifest["segments"]:
                            path = directory / segment["filename"]
                            member = tarfile.TarInfo(path.name)
                            member.size, member.mode = segment["bytes"], 0o600
                            with os.fdopen(open_private(path, os.O_RDONLY), "rb") as source:
                                archive.addfile(member, source)
                    stream.flush()
                    os.fsync(stream.fileno())
                # link is atomic and refuses to overwrite a concurrently created destination.
                os.link(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
            return {
                "id": session_id,
                "archive": str(target),
                "bytes": target.stat().st_size,
                "sha256": SessionStore.checksum(target),
            }

    def _unpack(self, source: BinaryIO, staging: Path) -> set[str]:
        remaining_archive = os.fstat(source.fileno()).st_size
        if remaining_archive > self.config.max_session_bytes + MAX_INDEX_BYTES + 131072:
            raise ValueError("Archive exceeds the local import budget")

        def read(size: int) -> bytes:
            nonlocal remaining_archive
            data = source.read(min(size, remaining_archive + 1))
            if len(data) > remaining_archive:
                raise ValueError("Archive grew during import; finish transfer before retrying")
            remaining_archive -= len(data)
            return data

        seen: set[str] = set()
        total = 0
        while True:
            header = read(512)
            if len(header) != 512:
                raise ValueError("Incomplete USTAR archive")
            if header == bytes(512):
                if read(512) != bytes(512):
                    raise ValueError("Invalid USTAR end marker")
                while chunk := read(65536):
                    if any(chunk):
                        raise ValueError("Unexpected trailing archive data")
                break
            try:
                member = tarfile.TarInfo.frombuf(header, encoding="utf-8", errors="strict")
            except (tarfile.TarError, UnicodeError, ValueError):
                raise ValueError("Invalid USTAR member header") from None
            name = member.name
            if (
                header[257:263] != b"ustar\0"
                or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                or member.linkname
                or name in seen
                or len(seen) >= MAX_ARCHIVE_MEMBERS
                or not (name in {"manifest.json", "index.json"} or SEGMENT_NAME.fullmatch(name))
            ):
                raise ValueError(
                    "Archive permits only unique flat regular manifest/index/pcap members"
                )
            limit = (
                MAX_MANIFEST_BYTES
                if name == "manifest.json"
                else (MAX_INDEX_BYTES if name == "index.json" else self.config.max_session_bytes)
            )
            if not 0 <= member.size <= limit:
                raise ValueError("Archive member exceeds the local size budget")
            if SEGMENT_NAME.fullmatch(name):
                total += member.size
                if total > self.config.max_session_bytes:
                    raise ValueError("Archive exceeds the local capture byte budget")
            seen.add(name)
            descriptor = open_private(staging / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(descriptor, "wb") as output:
                remaining = member.size
                while remaining:
                    chunk = read(min(65536, remaining))
                    if not chunk:
                        raise ValueError("Incomplete archive member")
                    if shutil.disk_usage(staging).free - len(chunk) < self.config.min_free_bytes:
                        raise ValueError(
                            "Insufficient import disk reserve; free storage before retrying"
                        )
                    output.write(chunk)
                    remaining -= len(chunk)
                output.flush()
                os.fsync(output.fileno())
            padding = (-member.size) % 512
            if read(padding) != bytes(padding):
                raise ValueError("Invalid archive padding")
        return seen

    def import_archive(self, source_path: str) -> dict:
        """Validate all archive data in private staging before atomically registering a new ID."""
        path = absolute_path(source_path)
        with self.store.lock(self.store.root / ".management.lock"):
            descriptor = open_private(path, os.O_RDONLY)
            staging: Path | None = None
            try:
                with os.fdopen(descriptor, "rb") as source:
                    size = os.fstat(source.fileno()).st_size
                    if not 1024 <= size <= self.config.max_session_bytes + MAX_INDEX_BYTES + 131072:
                        raise ValueError(
                            "Archive size exceeds the local import budget or is incomplete"
                        )
                    if shutil.disk_usage(self.store.root).free - size < self.config.min_free_bytes:
                        raise ValueError(
                            "Insufficient import disk reserve; free storage before retrying"
                        )
                    staging = Path(tempfile.mkdtemp(prefix=".import-", dir=self.store.root))
                    members = self._unpack(source, staging)
                if not {"manifest.json", "index.json"} <= members:
                    raise ValueError("Archive requires a manifest and inspection index")
                manifest = validate_manifest(
                    parse_metadata((staging / "manifest.json").read_bytes(), MAX_MANIFEST_BYTES),
                    self.config.max_session_bytes,
                )
                expected = {"manifest.json", "index.json"} | {
                    item["filename"] for item in manifest["segments"]
                }
                if members != expected:
                    raise ValueError("Archive members do not match the manifest")
                index = verified_index(staging, manifest)
                imported_index = parse_metadata(
                    (staging / "index.json").read_bytes(), MAX_INDEX_BYTES
                )
                try:
                    matches = json.dumps(imported_index, sort_keys=True) == json.dumps(
                        index, sort_keys=True
                    )
                except RecursionError:
                    raise ValueError("Capture index nesting exceeds the schema") from None
                if not matches:
                    raise ValueError("Archive index schema/content does not match the capture")
                source_id = manifest["id"]
                session_id = str(uuid4())
                manifest.update(
                    id=session_id,
                    origin_id=manifest.get("origin_id", source_id),
                    imported_at=datetime.now(timezone.utc).isoformat(),
                    pinned=False,
                )
                index["id"] = session_id
                atomic_write(staging / "manifest.json", json.dumps(manifest, indent=2) + "\n")
                save_index(staging, index)
                destination = self.store.session_path(session_id)
                if destination.exists():
                    raise ValueError("Generated import ID already exists; retry the operation")
                os.rename(staging, destination)
                staging = None
                return {"id": session_id, "origin_id": manifest["origin_id"], "imported": True}
            finally:
                if staging is not None:
                    # Only this freshly created, flat private staging directory is removed.
                    for child in staging.iterdir():
                        child.unlink()
                    staging.rmdir()
