"""Single-socket receiver with bounded datagrams and drop evidence."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import select
import socket
from threading import Event, Thread
import time

from trapdojo.core.mmsg import BatchReceiver, recvmmsg_available
from trapdojo.core.wire import EpochScope
from trapdojo.sink.extractor import ExpectedIdentity, RejectedDatagram, extract_identity
from trapdojo.sink.gap_tracker import GapTracker


def socket_drop_count(sock: socket.socket, proc_path: Path = Path("/proc/net/udp")) -> int:
    """Read the drop counter for this socket's inode in the current network namespace."""
    inode = str(os.fstat(sock.fileno()).st_ino)
    with proc_path.open(encoding="ascii") as source:
        if next(source, None) is None:
            raise ValueError("empty /proc/net/udp")
        for line in source:
            fields = line.split()
            if len(fields) >= 13 and fields[9] == inode:
                try:
                    return int(fields[-1])
                except ValueError as exc:
                    raise ValueError("invalid UDP socket drop counter") from exc
    raise LookupError("UDP socket not found in /proc/net/udp")


@dataclass(frozen=True)
class ReceiveResult:
    """Collected identities and evidence about the receiver itself."""

    trackers: dict[tuple[int, int, int], GapTracker]
    rejected: dict[str, int]
    socket_drops: int | None
    drop_evidence_error: str | None
    receive_buffer_bytes: int
    receiver_backend: str


def receive(
    sock: socket.socket,
    expected: ExpectedIdentity,
    *,
    duration_s: float,
    max_datagram_bytes: int = 2048,
    ready: Callable[[], None] | None = None,
) -> ReceiveResult:
    """Collect datagrams until the deadline, retaining unknown drop evidence as such."""
    if type(duration_s) not in (int, float) or not 0 < duration_s <= 86400:
        raise ValueError("duration_s must be greater than zero and at most 86400")
    if type(max_datagram_bytes) is not int or not 48 <= max_datagram_bytes <= 65535:
        raise ValueError("max_datagram_bytes must be in 48..65535")
    trackers: dict[tuple[int, int, int], GapTracker] = {}
    rejected: Counter[str] = Counter()
    initial_drops = None
    evidence_error = None
    try:
        initial_drops = socket_drop_count(sock)
    except (OSError, LookupError, ValueError) as exc:
        evidence_error = f"{type(exc).__name__}: {exc}"
    receive_buffer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    old_timeout = sock.gettimeout()
    end = time.monotonic() + duration_s
    stop_monitor = Event()
    drop_samples: list[int] = [] if initial_drops is None else [initial_drops]
    monitor_errors: list[str] = []

    def monitor() -> None:
        while not stop_monitor.wait(1):
            try:
                value = socket_drop_count(sock)
                if value < drop_samples[-1]:
                    raise ValueError("UDP socket drop counter decreased")
                drop_samples.append(value)
            except (OSError, LookupError, ValueError) as exc:
                monitor_errors.append(f"{type(exc).__name__}: {exc}")
                return

    backend = "recvmmsg" if recvmmsg_available() else "recvmsg"
    batch = BatchReceiver(sock, 128, max_datagram_bytes) if backend == "recvmmsg" else None
    thread = None
    if initial_drops is not None:
        thread = Thread(target=monitor, name="trapdojo-drop-monitor")
        thread.start()
    try:
        if ready is not None:
            ready()
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([sock], [], [], min(remaining, 0.25))
            if not ready:
                continue
            if batch is not None:
                try:
                    datagrams = batch.receive()
                except OSError as exc:
                    if exc.errno != errno.ENOSYS:
                        raise
                    batch = None
                    backend = "recvmsg_fallback_enosys"
                    continue
            else:
                data, _, flags, _ = sock.recvmsg(max_datagram_bytes, 0, socket.MSG_DONTWAIT)
                datagrams = [(data, flags)]
            for data, flags in datagrams:
                if flags & socket.MSG_TRUNC:
                    rejected["truncated"] += 1
                    continue
                try:
                    identity = extract_identity(data, expected)
                except RejectedDatagram as exc:
                    rejected[exc.reason] += 1
                    continue
                key = identity.generator_id, identity.stream_id, identity.epoch_id
                if key not in trackers:
                    trackers[key] = GapTracker(
                        identity.generator_id, identity.stream_id,
                        EpochScope(identity.run_token, identity.epoch_id),
                    )
                trackers[key].record(identity)
    finally:
        stop_monitor.set()
        if thread is not None:
            thread.join()
        sock.settimeout(old_timeout)
    delta = None
    if monitor_errors:
        evidence_error = monitor_errors[0]
    elif initial_drops is not None:
        try:
            if initial_drops:
                raise ValueError("socket already had drops before monitoring started")
            final_drops = socket_drop_count(sock)
            if final_drops < drop_samples[-1]:
                raise ValueError("UDP socket drop counter decreased")
            delta = final_drops - initial_drops
        except (OSError, LookupError, ValueError) as exc:
            evidence_error = f"{type(exc).__name__}: {exc}"
    return ReceiveResult(trackers, dict(rejected), delta, evidence_error, receive_buffer, backend)
