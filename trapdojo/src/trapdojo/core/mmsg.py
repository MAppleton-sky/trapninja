"""Linux batched UDP syscalls with explicit portable fallback detection."""

import ctypes
import errno
from functools import lru_cache
import socket
import sys

from trapdojo.generator.worker import SendResult


class _IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


class _MsgHdr(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_void_p), ("namelen", ctypes.c_uint),
        ("iov", ctypes.POINTER(_IOVec)), ("iovlen", ctypes.c_size_t),
        ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
        ("flags", ctypes.c_int),
    ]


class _MMsgHdr(ctypes.Structure):
    _fields_ = [("header", _MsgHdr), ("length", ctypes.c_uint)]


@lru_cache(maxsize=2)
def _function(name: str):
    if sys.platform != "linux":
        return None
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, name, None)
    if function is None:
        return None
    if name == "sendmmsg":
        function.argtypes = [ctypes.c_int, ctypes.POINTER(_MMsgHdr), ctypes.c_uint, ctypes.c_int]
    else:
        function.argtypes = [ctypes.c_int, ctypes.POINTER(_MMsgHdr), ctypes.c_uint,
                             ctypes.c_int, ctypes.c_void_p]
    function.restype = ctypes.c_int
    return function


def sendmmsg_available() -> bool:
    """Return whether the Linux batched send syscall binding exists."""
    return _function("sendmmsg") is not None


def sendmmsg(sock: socket.socket, payloads: list[bytes]) -> SendResult:
    """Send a prefix on a connected datagram/raw socket."""
    if not payloads:
        raise ValueError("sendmmsg requires at least one payload")
    function = _function("sendmmsg")
    if function is None:
        raise RuntimeError("sendmmsg is not available on this platform")
    buffers = [ctypes.create_string_buffer(payload, len(payload)) for payload in payloads]
    vectors = (_IOVec * len(buffers))()
    messages = (_MMsgHdr * len(buffers))()
    for index, (buffer, payload) in enumerate(zip(buffers, payloads)):
        vectors[index].base = ctypes.cast(buffer, ctypes.c_void_p)
        vectors[index].length = len(payload)
        messages[index].header.iov = ctypes.pointer(vectors[index])
        messages[index].header.iovlen = 1
    result = function(sock.fileno(), messages, len(messages), 0)
    if result < 0:
        error = ctypes.get_errno()
        return SendResult(0, f"send_errno_{error}", error not in (
            errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS))
    for index in range(result):
        if messages[index].length != len(payloads[index]):
            return SendResult(index, "short_datagram_send", True)
    return SendResult(result)


class BatchReceiver:
    """Reusable Linux recvmmsg buffers for one nonblocking socket."""

    def __init__(self, sock: socket.socket, batch_size: int, buffer_size: int) -> None:
        function = _function("recvmmsg")
        if function is None:
            raise RuntimeError("recvmmsg is not available on this platform")
        if type(batch_size) is not int or not 1 <= batch_size <= 1024:
            raise ValueError("batch_size must be in 1..1024")
        if type(buffer_size) is not int or not 1 <= buffer_size <= 65535:
            raise ValueError("buffer_size must be in 1..65535")
        self._socket = sock
        self._function = function
        self._buffers = [ctypes.create_string_buffer(buffer_size) for _ in range(batch_size)]
        self._vectors = (_IOVec * batch_size)()
        self._messages = (_MMsgHdr * batch_size)()
        self._buffer_size = buffer_size
        for index, buffer in enumerate(self._buffers):
            self._vectors[index].base = ctypes.cast(buffer, ctypes.c_void_p)
            self._vectors[index].length = buffer_size
            self._messages[index].header.iov = ctypes.pointer(self._vectors[index])
            self._messages[index].header.iovlen = 1

    def receive(self) -> list[tuple[bytes, int]]:
        """Return each datagram's actual bounded bytes and message flags."""
        for message in self._messages:
            message.header.flags = 0
            message.length = 0
        result = self._function(self._socket.fileno(), self._messages, len(self._messages),
                                socket.MSG_DONTWAIT, None)
        if result < 0:
            error = ctypes.get_errno()
            if error in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                return []
            raise OSError(error, "recvmmsg failed")
        return [
            (self._buffers[index].raw[:min(self._messages[index].length, self._buffer_size)],
             self._messages[index].header.flags)
            for index in range(result)
        ]


def recvmmsg_available() -> bool:
    """Return whether the Linux batched receive syscall binding exists."""
    return _function("recvmmsg") is not None
