"""Verify Linux batched transport preserves message lengths and flags."""

import socket
import sys

import pytest

from trapdojo.core.mmsg import BatchReceiver, recvmmsg_available, sendmmsg, sendmmsg_available


@pytest.mark.skipif(sys.platform != "linux", reason="Linux-only mmsg syscalls")
def test_batched_receive_reuses_buffers_without_stale_bytes():
    assert sendmmsg_available() and recvmmsg_available()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.connect(receiver.getsockname())
            batch = BatchReceiver(receiver, 8, 4)
            assert sendmmsg(sender, [b"1234", b"12345"]).accepted == 2
            result = batch.receive()
            assert result[0] == (b"1234", 0)
            assert result[1][0] == b"1234"
            assert result[1][1] & socket.MSG_TRUNC
            assert sendmmsg(sender, [b"x"]).accepted == 1
            assert batch.receive() == [(b"x", 0)]
