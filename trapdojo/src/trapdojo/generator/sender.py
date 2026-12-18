"""Connected UDP and explicitly authorised raw IPv4 batch transports."""

import errno
from ipaddress import IPv4Address
import secrets
import socket
import sys

from trapdojo.core.manifest import RunConfig
from trapdojo.core.mmsg import sendmmsg, sendmmsg_available
from trapdojo.generator.raw_packet import build_ipv4_udp
from trapdojo.generator.sources import SourcePool
from trapdojo.generator.worker import SendResult


class ConnectedSender:
    """Own a nonblocking socket and disclose the effective send backend."""

    def __init__(self, config: RunConfig, source_port: int) -> None:
        self._config = config
        if type(source_port) is not int or not 1024 <= source_port <= 65535:
            raise ValueError("source port must be in 1024..65535")
        self._source_port = source_port
        self._pool = None
        self.backend = "sendmmsg" if sendmmsg_available() else "send"
        if config.source_mode == "spoof":
            self._pool = SourcePool.from_lists(config.source_ips, config.approved_source_ips)
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            try:
                self._socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            except OSError:
                self._socket.close()
                raise
        else:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if config.source_mode == "spoof":
                self._socket.bind((config.generator_ip, 0))
            if config.source_mode == "udp":
                if sys.platform == "linux":
                    self._socket.setsockopt(socket.IPPROTO_IP, 10, 2)
                elif not IPv4Address(config.target_ip).is_loopback:
                    raise OSError("DF enforcement is unavailable on this platform")
                self._socket.bind((config.generator_ip, source_port))
            self._socket.setblocking(False)
            self._socket.connect((config.target_ip, config.target_port))
        except OSError:
            self._socket.close()
            raise

    def close(self) -> None:
        """Close the socket after all pending work has settled."""
        self._socket.close()

    def send(self, packets: list[tuple[int, bytes]]) -> SendResult:
        """Send a prefix; retries keep each sequence and its selected source."""
        payloads = []
        for sequence, payload in packets:
            if len(payload) + 28 > self._config.mtu:
                return SendResult(0, "template_exceeds_mtu", True)
            if self._pool is not None:
                payload = build_ipv4_udp(
                    self._pool.select(sequence), IPv4Address(self._config.target_ip),
                    self._source_port, self._config.target_port, payload,
                    identification=secrets.randbelow(65535) + 1, mtu=self._config.mtu,
                )
            payloads.append(payload)
        if self.backend == "sendmmsg":
            result = sendmmsg(self._socket, payloads)
            if result.accepted or result.reason != f"send_errno_{errno.ENOSYS}":
                return result
            self.backend = "send_fallback_enosys"
        accepted = 0
        for payload in payloads:
            try:
                sent = self._socket.send(payload)
            except OSError as exc:
                return SendResult(accepted, f"send_errno_{exc.errno}", exc.errno not in (
                    errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS))
            if sent != len(payload):
                return SendResult(accepted, "short_datagram_send", True)
            accepted += 1
        return SendResult(accepted)
