"""Explicit single-datagram fallback for paced UDP batch sends."""

import errno
import socket

from trapdojo.generator.worker import SendResult


def sendto_batch(
    sock: socket.socket, destination: tuple[str, int], packets: list[tuple[int, bytes]],
) -> SendResult:
    """Send an accepted prefix and report transient or fatal errors explicitly."""
    accepted = 0
    for _, payload in packets:
        try:
            sent = sock.sendto(payload, destination)
        except OSError as exc:
            reason = f"send_errno_{exc.errno}"
            return SendResult(accepted, reason, exc.errno not in (
                errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS,
            ))
        if sent != len(payload):
            return SendResult(accepted, "short_datagram_send", True)
        accepted += 1
    return SendResult(accepted)
