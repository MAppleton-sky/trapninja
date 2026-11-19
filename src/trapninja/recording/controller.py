"""Foreground supervisor for a passive, resource-bounded native recorder."""

import logging
import os
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator
from uuid import uuid4

from .. import __version__
from .config import CaptureConfig, CaptureRequest, absolute_path
from .pcap import CaptureLimit, MAX_SNAPLEN, PcapSink
from .storage import SessionStore, atomic_write, open_private

logger = logging.getLogger("trapninja")


def utc_now() -> str:
    """Return an unambiguous UTC timestamp for manifest metadata."""
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def stop_signals(event: threading.Event) -> Iterator[None]:
    """Restore the caller's signal handlers after cooperative shutdown."""
    handlers = {}
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        handlers[number] = signal.signal(number, lambda _number, _frame: event.set())
    try:
        yield
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)


class CaptureController:
    """Own one tcpdump child; no sockets/listeners or forwarding imports."""

    def __init__(self, config: CaptureConfig) -> None:
        self.config = config
        self.store = SessionStore(config.storage_root)
        self.stop_event = threading.Event()
        self.manifest: dict = {}
        self._stderr = bytearray()
        self._diagnostics_overflow = False

    def run(self, request: CaptureRequest, on_start: Callable[[str], None] | None = None) -> dict:
        """Record until explicit stop or a limit, always finalizing owned resources."""
        request.validate(self.config)
        executable = shutil.which("tcpdump", path="/usr/sbin:/usr/bin:/sbin:/bin")
        if executable is None:
            raise RuntimeError("tcpdump is required; provision the platform package before capture")
        if shutil.disk_usage(self.store.root).free < self.config.min_free_bytes + 24:
            raise RuntimeError(
                "Insufficient free disk space; free storage or review min_free_bytes"
            )
        self._prepare_metrics()
        with self.store.lock(self.store.root / ".active.lock"):
            session_id = str(uuid4())
            directory = self.store.session_path(session_id)
            directory.mkdir(mode=0o700)
            with self.store.lock(directory / "controller.lock"):
                return self._record(request, executable, directory, session_id, on_start)

    def _record(
        self,
        request: CaptureRequest,
        executable: str,
        directory: Path,
        session_id: str,
        on_start: Callable[[str], None] | None,
    ) -> dict:
        self.manifest = {
            "schema_version": 1,
            "application_version": __version__,
            "capture_host": socket.gethostname(),
            "id": session_id,
            "name": request.name,
            "purpose": request.purpose,
            "state": "starting",
            "quality": "loss_unknown",
            "created_at": utc_now(),
            "started_at": None,
            "stopped_at": None,
            "interface": request.interface,
            "sources": list(request.sources),
            "ports": list(request.ports),
            "duration_seconds": request.duration_seconds,
            "max_session_bytes": self.config.max_session_bytes,
            "bytes_recorded": 0,
            "packets_recorded": 0,
            "truncated_packets": 0,
            "backend_dropped": None,
            "failures": 0,
            "stop_reason": None,
            "segments": [],
        }
        self.store.save(self.manifest)
        partial = directory / "packets-000001.pcap.partial"
        failure: str | None = None
        try:
            self._publish()
            if on_start:
                on_start(session_id)
            descriptor = open_private(partial, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(descriptor, "wb", buffering=0) as stream:
                sink = PcapSink(stream, self.config.max_session_bytes)
                arguments = [
                    executable,
                    "-n",
                    "-p",
                    "-U",
                    "-Q",
                    "in",
                    "-i",
                    request.interface,
                    "-s",
                    str(MAX_SNAPLEN),
                    "-w",
                    "-",
                    request.packet_filter(),
                ]
                with stop_signals(self.stop_event):
                    self._supervise(arguments, sink, directory, request.duration_seconds)
                stream.flush()
                os.fsync(stream.fileno())
                self._counts(sink)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            # Never include native stderr or payloads in logs/exception messages.
            failure = type(error).__name__
            self.manifest["failures"] += 1
            self.manifest["state"] = "failed"
            self.manifest["stop_reason"] = self.manifest["stop_reason"] or "recorder_error"
            logger.warning(
                "Capture session %s failed (%s); inspect status and prerequisites",
                session_id,
                failure,
            )
        self.manifest["stopped_at"] = utc_now()
        try:
            if failure is None:
                self.manifest["state"] = "finalizing"
                self.store.save(self.manifest)
                final = directory / "packets-000001.pcap"
                digest = self.store.checksum(partial)
                os.replace(partial, final)
                self.manifest["segments"] = [
                    {
                        "filename": final.name,
                        "bytes": final.stat().st_size,
                        "sha256": digest,
                    }
                ]
                self.manifest["state"] = "complete"
        except (OSError, ValueError) as error:
            self.manifest.update(state="failed", stop_reason="finalization_error")
            self.manifest["failures"] += 1
            logger.warning(
                "Capture session %s finalization failed (%s); preserve partial files",
                session_id,
                type(error).__name__,
            )
        self._publish()
        return self.manifest

    def _supervise(
        self, arguments: list[str], sink: PcapSink, directory: Path, duration: float
    ) -> None:
        with subprocess.Popen(
            arguments,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        ) as process:
            if process.stdout is None or process.stderr is None:
                raise RuntimeError("Recorder pipes could not be opened")
            with selectors.DefaultSelector() as selector:
                for pipe, kind in ((process.stdout, "packets"), (process.stderr, "diagnostics")):
                    os.set_blocking(pipe.fileno(), False)
                    selector.register(pipe, selectors.EVENT_READ, kind)
                started = time.monotonic()
                last_publish = started
                stopping: float | None = None
                discard = False
                forced = False
                try:
                    while selector.get_map():
                        now = time.monotonic()
                        reason = self.manifest["stop_reason"]
                        if reason is None:
                            if self.stop_event.is_set():
                                reason = "signal"
                            elif (directory / "stop.request").exists():
                                reason = "operator_stop"
                            elif now - started >= duration:
                                reason = "duration_limit"
                            elif shutil.disk_usage(directory).free <= self.config.min_free_bytes:
                                reason = "disk_reserve"
                                discard = True
                            if reason:
                                self.manifest.update(state="stopping", stop_reason=reason)
                        if reason and stopping is None:
                            stopping = now
                            if process.poll() is None:
                                process.send_signal(signal.SIGINT)
                        if stopping is not None and now - stopping > 5:
                            forced = True
                            break
                        for key, _ in selector.select(timeout=0.25):
                            try:
                                chunk = os.read(key.fd, 65536)
                            except BlockingIOError:
                                continue
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            if key.data == "diagnostics":
                                remaining = max(0, 65536 - len(self._stderr))
                                self._stderr.extend(chunk[:remaining])
                                self._diagnostics_overflow |= len(chunk) > remaining
                            elif not discard:
                                # Keep the reserve check off the live pipeline, before each write.
                                if (
                                    shutil.disk_usage(directory).free - len(chunk)
                                    < self.config.min_free_bytes
                                ):
                                    self.manifest.update(
                                        state="stopping", stop_reason="disk_reserve"
                                    )
                                    discard = True
                                    continue
                                try:
                                    sink.feed(chunk)
                                except CaptureLimit:
                                    self.manifest.update(state="stopping", stop_reason="byte_limit")
                                    discard = True
                                if sink.snaplen and self.manifest["started_at"] is None:
                                    self.manifest["started_at"] = utc_now()
                                    if self.manifest["stop_reason"] is None:
                                        self.manifest["state"] = "recording"
                        self._counts(sink)
                        if now - last_publish >= 1:
                            self._publish()
                            last_publish = now
                        if process.poll() is not None and stopping is None:
                            stopping = now
                    if process.poll() is None:
                        if forced:
                            process.kill()
                        else:
                            process.send_signal(signal.SIGINT)
                    try:
                        result = process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                        forced = True
                    if (
                        forced
                        or result not in (0, -signal.SIGINT)
                        or not sink.snaplen
                        or self.manifest["stop_reason"] is None
                    ):
                        raise RuntimeError(
                            "Recorder exited unexpectedly or did not stop gracefully"
                        )
                    if sink.buffer and not discard:
                        raise ValueError("Recorder ended with an incomplete pcap record")
                finally:
                    self._counts(sink)
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
                    self._finish_quality(discard or bool(sink.buffer))

    def _counts(self, sink: PcapSink) -> None:
        self.manifest.update(
            bytes_recorded=sink.bytes_written,
            packets_recorded=sink.packets,
            truncated_packets=sink.truncated,
        )

    def _finish_quality(self, discard: bool) -> None:
        match = re.search(rb"(?m)^(\d+) packets? dropped by kernel\s*$", self._stderr)
        dropped = int(match.group(1)) if match and not self._diagnostics_overflow else None
        self.manifest["backend_dropped"] = dropped
        if discard or self.manifest["truncated_packets"] or dropped:
            self.manifest["quality"] = "loss_detected"
            logger.warning(
                "Capture session %s has missing/truncated capture data", self.manifest["id"]
            )
        elif dropped is None:
            self.manifest["quality"] = "loss_unknown"
            logger.warning(
                "Capture session %s has unknown backend drop counts", self.manifest["id"]
            )
        else:
            self.manifest["quality"] = "no_reported_loss"

    def _prepare_metrics(self) -> None:
        path = absolute_path(self.config.metrics_directory)
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
        info = path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError("Capture metrics directory must be owned and not group/world writable")

    def _publish(self) -> None:
        self.store.save(self.manifest)
        active = int(self.manifest["state"] in {"starting", "recording", "stopping", "finalizing"})
        values = {
            "trapninja_capture_controller_last_update_seconds": time.time(),
            "trapninja_capture_active": active,
            "trapninja_capture_packets_recorded": self.manifest["packets_recorded"],
            "trapninja_capture_bytes_recorded": self.manifest["bytes_recorded"],
            "trapninja_capture_failures": self.manifest["failures"],
            "trapninja_capture_loss_detected": int(self.manifest["quality"] == "loss_detected"),
            "trapninja_capture_loss_unknown": int(self.manifest["quality"] == "loss_unknown"),
        }
        dropped = self.manifest["backend_dropped"]
        if dropped is not None:
            values["trapninja_capture_backend_dropped"] = dropped
        content = (
            "\n".join(f"# TYPE {name} gauge\n{name} {value}" for name, value in values.items())
            + "\n"
        )
        atomic_write(
            absolute_path(self.config.metrics_directory) / "trapninja_capture.prom",
            content,
            private=False,
        )
