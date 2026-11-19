"""Private session storage, cross-process locks and atomic metadata writes."""

import fcntl
import hashlib
import json
import logging
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Iterator
from uuid import UUID, uuid4

from .config import absolute_path

TERMINAL_STATES = frozenset({"complete", "failed", "interrupted"})
logger = logging.getLogger("trapninja")


class CaptureBusy(RuntimeError):
    """A recorder or management operation currently owns the requested lock."""


def private_directory(path: Path) -> Path:
    """Create private storage or reject an existing unsafe directory."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(f"Capture directory must be owned by this user with mode 0700: {path}")
    return path


def open_private(path: Path, flags: int) -> int:
    """Open an owned, private regular file without following its final symlink."""
    descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        os.close(descriptor)
        raise ValueError(f"Capture file must be owned, private and not linked: {path.name}")
    return descriptor


def atomic_write(path: Path, content: str, *, private: bool = True) -> None:
    """Publish a complete file without following or leaving temporary symlinks."""
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    descriptor = open_private(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            if not private:
                os.fchmod(stream.fileno(), 0o644)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def parse_metadata(data: bytes, limit: int) -> dict:
    """Parse bounded, strict JSON objects without leaking input in decoder diagnostics."""
    if len(data) > limit:
        raise ValueError("Capture metadata exceeds its size limit")

    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate JSON fields")
        return result

    def invalid_constant(_value: str) -> None:
        raise ValueError("Invalid JSON constant")

    try:
        result = json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (ValueError, RecursionError, UnicodeError):
        raise ValueError("Invalid capture metadata JSON; check schema and encoding") from None
    if not isinstance(result, dict):
        raise ValueError("Capture metadata must contain a JSON object")
    return result


class SessionStore:
    """Store sessions under generated IDs; serialize recorders across processes."""

    def __init__(self, root: str) -> None:
        self.root = private_directory(absolute_path(root))

    def session_path(self, session_id: str) -> Path:
        """Resolve only canonical UUID directories, never user-supplied paths."""
        if str(UUID(session_id)) != session_id:
            raise ValueError("Session ID must be a canonical UUID")
        path = self.root / session_id
        if path.is_symlink():
            raise ValueError("Session directories must not be symbolic links")
        if path.exists():
            private_directory(path)
        return path

    @contextmanager
    def lock(self, path: Path) -> Iterator[IO[bytes]]:
        """Hold an advisory exclusive lock with a private no-follow file."""
        descriptor = open_private(path, os.O_RDWR | os.O_CREAT)
        with os.fdopen(descriptor, "r+b") as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CaptureBusy(
                    "Another capture operation/controller is active; retry after it finishes"
                ) from error
            try:
                yield stream
            finally:
                fcntl.flock(stream, fcntl.LOCK_UN)

    def save(self, manifest: dict) -> None:
        """Atomically save bounded metadata containing no packet payloads."""
        path = self.session_path(manifest["id"]) / "manifest.json"
        atomic_write(path, json.dumps(manifest, indent=2) + "\n")

    def read(self, session_id: str) -> dict:
        """Read a session and surface a missing controller as interrupted."""
        directory = self.session_path(session_id)
        manifest = self._read_manifest(directory)
        if manifest.get("state") not in TERMINAL_STATES:
            try:
                with self.lock(directory / "controller.lock"):
                    # Final publication may have happened after the first read.
                    manifest = self._read_manifest(directory)
                    if manifest.get("state") not in TERMINAL_STATES:
                        manifest.update(state="interrupted", stop_reason="controller_missing")
                        logger.warning("Capture session %s has no running controller", session_id)
            except CaptureBusy:
                pass  # Lock contention is the expected signal of a running controller.
        return manifest

    @staticmethod
    def _read_manifest(directory: Path) -> dict:
        descriptor = open_private(directory / "manifest.json", os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as stream:
            manifest = parse_metadata(stream.read(65537), 65536)
        if not isinstance(manifest, dict) or manifest.get("id") != directory.name:
            raise ValueError("Session manifest ID does not match its directory")
        if not isinstance(manifest.get("state"), str) or manifest["state"] not in (
            TERMINAL_STATES | {"starting", "recording", "stopping", "finalizing"}
        ):
            raise ValueError("Invalid session manifest state; inspect metadata before retrying")
        return manifest

    def list_sessions(self) -> list[dict]:
        """List every recording; malformed manifests are reported, not skipped."""
        sessions = []
        for path in sorted(self.root.iterdir()):
            if path.name.startswith("."):
                continue
            if path.is_dir() or path.is_symlink():
                sessions.append(self.read(path.name))
        return sessions

    def request_stop(self, session_id: str) -> dict:
        """Request cooperative stop; never signal a PID obtained from disk."""
        manifest = self.read(session_id)
        stop_path = self.session_path(session_id) / "stop.request"
        if manifest["state"] not in TERMINAL_STATES and not stop_path.exists():
            atomic_write(stop_path, "stop\n")
        return manifest

    @staticmethod
    def checksum(path: Path) -> str:
        """Hash a finalized segment without reading it into memory."""
        descriptor = open_private(path, os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
