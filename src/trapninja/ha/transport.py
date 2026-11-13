"""Authenticated TLS transport helpers for HA peer communication."""

import hashlib
import hmac
import json
import socket
import ssl
import struct
import threading
from typing import Any, Dict, Tuple


MAX_FRAME_SIZE = 16 * 1024 * 1024
_SEQUENCE_WINDOW_SIZE = 64


def create_tls_contexts(config) -> Tuple[ssl.SSLContext, ssl.SSLContext]:
    """Create TLS 1.3 mutual-authentication contexts for HA connections."""
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_3
    server_context.maximum_version = ssl.TLSVersion.TLSv1_3
    server_context.load_cert_chain(config.tls_cert_file, config.tls_key_file)
    server_context.load_verify_locations(cafile=config.tls_ca_file)
    server_context.verify_mode = ssl.CERT_REQUIRED

    client_context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=config.tls_ca_file,
    )
    client_context.minimum_version = ssl.TLSVersion.TLSv1_3
    client_context.maximum_version = ssl.TLSVersion.TLSv1_3
    client_context.load_cert_chain(config.tls_cert_file, config.tls_key_file)

    return server_context, client_context


def _canonical_json(data: Dict[str, Any]) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def encode_authenticated_json(data: Dict[str, Any], shared_secret: str) -> bytes:
    """Serialize a JSON envelope authenticated with HMAC-SHA-256."""
    if not shared_secret:
        raise ValueError("HA shared_secret is required for message authentication")

    payload = dict(data)
    payload.pop("auth_tag", None)
    payload["auth_tag"] = hmac.new(
        shared_secret.encode("utf-8"),
        _canonical_json(payload),
        hashlib.sha256,
    ).hexdigest()
    return _canonical_json(payload)


def decode_authenticated_json(data: bytes, shared_secret: str) -> Dict[str, Any]:
    """Parse and authenticate a JSON envelope; reject missing/invalid tags."""
    if not shared_secret:
        raise ValueError("HA shared_secret is required for message authentication")

    payload = json.loads(data.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("HA JSON message must be an object")

    received_tag = payload.pop("auth_tag", None)
    if not isinstance(received_tag, str):
        raise ValueError("HA JSON message is missing its authentication tag")

    expected_tag = hmac.new(
        shared_secret.encode("utf-8"),
        _canonical_json(payload),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("HA JSON message authentication failed")

    payload["auth_tag"] = received_tag
    return payload


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """Send one length-prefixed HA message."""
    if len(payload) > MAX_FRAME_SIZE:
        raise ValueError(f"HA message exceeds maximum size of {MAX_FRAME_SIZE} bytes")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def _receive_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("HA connection closed before the full message arrived")
        chunks.extend(chunk)
    return bytes(chunks)


def receive_frame(sock: socket.socket) -> bytes:
    """Receive one bounded length-prefixed HA message."""
    header = _receive_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length > MAX_FRAME_SIZE:
        raise ValueError(f"HA message exceeds maximum size of {MAX_FRAME_SIZE} bytes")
    return _receive_exact(sock, length)


class SequenceWindow:
    """Reject duplicate and excessively stale message sequence numbers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sequences: Dict[str, Tuple[int, int]] = {}

    def accept(self, sender: str, sequence: Any) -> bool:
        if not sender or type(sequence) is not int or sequence < 1:
            return False

        mask = (1 << _SEQUENCE_WINDOW_SIZE) - 1
        with self._lock:
            previous = self._sequences.get(sender)
            if previous is None:
                self._sequences[sender] = (sequence, 1)
                return True

            highest, seen = previous
            if sequence > highest:
                advance = sequence - highest
                updated_seen = 1 if advance >= _SEQUENCE_WINDOW_SIZE else (
                    (seen << advance) | 1
                ) & mask
                self._sequences[sender] = (sequence, updated_seen)
                return True

            offset = highest - sequence
            if offset >= _SEQUENCE_WINDOW_SIZE or seen & (1 << offset):
                return False

            self._sequences[sender] = (highest, seen | (1 << offset))
            return True
