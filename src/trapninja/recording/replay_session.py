"""Verified named-session replay in a dedicated, lab-only child process."""

import hashlib
import ipaddress
import json
import logging
import os
import platform
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

from .catalogue import Catalogue, validate_manifest, verified_index
from .config import CaptureConfig, absolute_path
from .pcap import iter_records
from .replay_profile import ReplayError, read_profile, validate_profile
from .replay_reader import DatagramReader
from .storage import SessionStore, atomic_write, open_private, parse_metadata, private_directory

logger = logging.getLogger("trapninja.replay")
COUNTERS = (
    "frames_read", "datagrams", "reassembled_datagrams", "selected", "skipped",
    "injected", "processing_started", "processed", "blocked", "routed_default", "routed_redirected",
    "send_attempts", "udp_send_successes", "send_failures", "processing_failures",
    "v3_converted", "would_send", "passes_completed", "pending_datagrams", "frames_remaining",
    "pending_selected",
)


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_safety() -> None:
    """Keep the live-daemon gate, fail closed on uncertainty and prohibit bypasses."""
    if os.environ.get("TRAPNINJA_REPLAY_ALLOW") == "1":
        raise ValueError("Managed replay prohibits safety overrides; unset TRAPNINJA_REPLAY_ALLOW")
    path = Path("/var/run/trapninja.pid")
    if path.is_symlink():
        raise ValueError("Cannot establish replay safety from a symbolic-link daemon PID file")
    try:
        with path.open() as stream:
            text = stream.read(33).strip()
    except FileNotFoundError:
        return
    try:
        pid = int(text)
        if pid <= 0:
            raise ValueError
    except ValueError:
        raise ValueError("Cannot establish replay safety: invalid daemon PID file") from None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return
    raise ValueError("Live daemon detected; use a separate lab host for managed replay")


def _save_report(directory: Path, report: dict) -> None:
    atomic_write(directory / "report.json", json.dumps(report, indent=2) + "\n")
    lines = [
        f"trapninja_replay_{key} {value}\n" for key, value in report["counts"].items()
    ]
    lines.append(f'trapninja_replay_failed {int(report["status"] in {"failed", "interrupted"})}\n')
    atomic_write(directory / "replay.prom", "".join(lines))


def _read_json(path: Path, limit: int = 1048576) -> dict:
    descriptor = open_private(path, os.O_RDONLY)
    with os.fdopen(descriptor, "rb") as stream:
        return parse_metadata(stream.read(limit + 1), limit)


def run_session(
    config: CaptureConfig, session_id: str, profile_path: Path,
    repeat: int = 1, dry_run: bool = False, preview: bool = True,
) -> dict:
    """Lock immutable evidence and launch a fresh interpreter, never live pipeline globals."""
    if type(repeat) is not int or not 1 <= repeat <= 1000:
        raise ValueError("Replay repeat must be an integer from 1 to 1000")
    check_safety()
    profile = read_profile(profile_path)
    catalogue = Catalogue(config)
    store = catalogue.store
    source = store.session_path(session_id)
    with store.lock(source / "controller.lock"):
        manifest = catalogue.manifest(session_id)
        verified_index(source, manifest)
        directory = private_directory(store.root / ".replay-runs" / str(uuid4()))
        # A complete, immutable routing snapshot is passed, not a production config directory.
        request = {
            "source": str(source), "manifest": manifest, "profile": profile,
            "max_session_bytes": config.max_session_bytes, "repeat": repeat, "dry_run": dry_run,
        }
        atomic_write(directory / "request.json", json.dumps(request))
        report = {
            "schema_version": 1, "run_id": directory.name, "session_id": session_id,
            "source_sha256": _digest(manifest["segments"]), "profile_sha256": _digest(profile),
            "status": "starting", "dry_run": dry_run, "repeat": repeat,
            "created_at": time.time(), "duration_seconds": 0, "pacing_seconds": 0,
            "counts": dict.fromkeys(COUNTERS, 0),
            "delivery_note": "UDP send success does not prove NMS receipt or acceptance.",
            "error": None,
            "report_directory": str(directory),
            "effective_profile": {key: value for key, value in profile.items()
                                  if key != "credentials_file"},
        }
        report["counts"]["frames_remaining"] = manifest["packets_recorded"] * repeat
        _save_report(directory, report)
        if preview:
            print(f"Replay run: {directory.name}\nReports: {directory}", flush=True)
            print("Effective lab profile (credentials omitted):", flush=True)
            print(json.dumps(report["effective_profile"], indent=2), flush=True)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("TRAPNINJA_")}
        source_root = str(Path(__file__).resolve().parents[2])
        environment["PYTHONPATH"] = os.pathsep.join(
            item for item in (source_root, environment.get("PYTHONPATH", "")) if item
        )
        environment["TRAPNINJA_CONFIG"] = str(directory)
        # Configuration imports, if requested by a shared parser, cannot fall back to production.
        atomic_write(directory / "trapninja.json",
                     json.dumps({"interface": "lo", "bind_address": "127.0.0.1"}))
        try:
            process = subprocess.Popen(
                [sys.executable, *(["-O"] * sys.flags.optimize),
                 "-m", "trapninja.recording.replay_session", str(directory)],
                env=environment, start_new_session=True,
            )
        except OSError:
            report.update(status="failed", error="Cannot start isolated replay interpreter")
            report["counts"]["processing_failures"] += 1
            _save_report(directory, report)
            raise
        try:
            returncode = process.wait()
        except KeyboardInterrupt:
            process.send_signal(signal.SIGTERM)
            try:
                returncode = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                returncode = process.wait()
        report = _read_json(directory / "report.json")
        report["python_version"] = platform.python_version()
        report["python_optimization"] = sys.flags.optimize
        if report["status"] in {"starting", "running"} or (
            returncode != 0 and report["status"] == "complete"
        ):
            report.update(status="interrupted", error="Replay worker exited before clean completion")
            report["counts"]["processing_failures"] += 1
            _save_report(directory, report)
            logger.warning("Replay worker interrupted; inspect the saved run report")
        return report


def playback(directory: Path, stop: threading.Event) -> int:
    """Process one isolated run synchronously, with no pending worker/forwarding queues."""
    report = _read_json(directory / "report.json")
    start = time.monotonic()
    reader = DatagramReader()
    counts = report["counts"]
    try:
        check_safety()
        request = _read_json(directory / "request.json", 262144)
        profile = validate_profile(request["profile"])
        manifest = validate_manifest(request["manifest"], request["max_session_bytes"])
        source = absolute_path(request["source"])
        private_directory(source)
        if source.name != manifest["id"] or _digest(manifest["segments"]) != report["source_sha256"]:
            raise ValueError("Replay source identity/digest mismatch")
        if _digest(profile) != report["profile_sha256"]:
            raise ValueError("Replay profile digest mismatch")
        verified_index(source, manifest)
        from .replay_pipeline import LabPipeline

        pipeline = LabPipeline(profile, counts, request["dry_run"])
        sources = [ipaddress.IPv4Network(item) for item in profile["sources"]]
        ports = profile["ports"] or manifest["ports"]
        report["status"] = "running"
        _save_report(directory, report)
        last_sent = None
        last_checkpoint = time.monotonic()
        for _ in range(request["repeat"]):
            counts["reassembled_datagrams"] += reader.reassembled
            reader = DatagramReader()
            previous = None
            for segment in manifest["segments"]:
                descriptor = open_private(source / segment["filename"], os.O_RDONLY)
                with os.fdopen(descriptor, "rb") as stream:
                    for timestamp, frame, original, linktype in iter_records(stream):
                        if stop.is_set():
                            break
                        counts["frames_read"] += 1
                        counts["frames_remaining"] -= 1
                        datagram = reader.feed(timestamp, frame, original, linktype)
                        if datagram is None:
                            continue
                        counts["datagrams"] += 1
                        ip, port, payload = datagram
                        if port not in ports or (sources and not any(
                            ipaddress.IPv4Address(ip) in network for network in sources
                        )):
                            counts["skipped"] += 1
                            continue
                        counts["selected"] += 1
                        gap = 0 if previous is None else max(0, (timestamp - previous) / 1e6)
                        if profile["timing"] == "compressed":
                            gap = min(gap, profile["max_gap_seconds"])
                        delay = max(gap, 1 / profile["rate"]) if last_sent is not None else 0
                        report["pacing_seconds"] += delay
                        if not request["dry_run"] and last_sent is not None:
                            if stop.wait(max(0, last_sent + delay - time.monotonic())):
                                break
                        if not request["dry_run"]:
                            counts["injected"] += 1
                        counts["processing_started"] += 1
                        last_sent = time.monotonic()
                        pipeline.process(ip, payload)
                        counts["processed"] += 1
                        previous = timestamp
                        now = time.monotonic()
                        if now - last_checkpoint >= 1:
                            _save_report(directory, report)
                            last_checkpoint = now
                if stop.is_set():
                    break
            if stop.is_set():
                break
            reader.finish()
            counts["passes_completed"] += 1
        report["status"] = "cancelled" if stop.is_set() else "complete"
    except Exception as error:
        # Legacy decoders can include payload values in diagnostics. Never serialize their exceptions.
        report.update(status="failed",
                      error=str(error) if isinstance(error, ReplayError) else
                            "Replay processing/preflight failed; verify source integrity, fragment "
                            "completeness, lab profile, source credentials and socket prerequisites")
        counts["processing_failures"] += 1
        logger.warning("%s", report["error"])
    finally:
        counts["pending_datagrams"] = len(reader.pending)
        counts["pending_selected"] = counts["selected"] - counts["processing_started"]
        counts["reassembled_datagrams"] += reader.reassembled
        report["duration_seconds"] = time.monotonic() - start
        _save_report(directory, report)
    return 0 if report["status"] == "complete" else 130 if report["status"] == "cancelled" else 1


def main() -> int:
    """Configure isolated, sanitized diagnostics and cooperative signal cancellation."""
    # Existing decoder/forwarder diagnostics may contain payload values. Their failures are
    # counted and reported by this controller instead; they must never reach replay logs.
    logging.basicConfig(handlers=[logging.NullHandler()], force=True)
    logger.addHandler(logging.StreamHandler())
    logger.propagate = False
    logger.setLevel(logging.WARNING)
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda _signum, _frame: stop.set())
    if len(sys.argv) != 2:
        return 1
    return playback(private_directory(absolute_path(sys.argv[1])), stop)


if __name__ == "__main__":
    raise SystemExit(main())
