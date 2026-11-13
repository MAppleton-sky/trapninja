"""Tests for authenticated HA transport primitives."""

import datetime
import ipaddress
import socket
import ssl
import threading

import pytest
from fixtures.secrets import new_test_secret


def _create_test_tls_files(tmp_path):
    """Create a self-signed certificate for isolated TLS context tests."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    certificate_path = tmp_path / "ha-cert.pem"
    key_path = tmp_path / "ha-key.pem"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return certificate_path, key_path


def test_json_authentication_detects_tampering():
    """HMAC authenticates all JSON envelope fields."""
    from trapninja.ha.transport import (
        decode_authenticated_json,
        encode_authenticated_json,
    )

    secret = new_test_secret()
    encoded = encode_authenticated_json(
        {"type": "config_request", "sender": "peer", "sequence": 1},
        secret,
    )
    authenticated = decode_authenticated_json(encoded, secret)
    assert authenticated["type"] == "config_request"

    authenticated["sequence"] = 2
    tampered = __import__("json").dumps(authenticated).encode()
    with pytest.raises(ValueError, match="authentication failed"):
        decode_authenticated_json(tampered, secret)


def test_sequence_window_rejects_duplicates_and_stale_messages():
    """Replay checks allow modest reordering but reject duplicates and old sequences."""
    from trapninja.ha.transport import SequenceWindow

    window = SequenceWindow()
    assert window.accept("peer", 3)
    assert window.accept("peer", 1)
    assert window.accept("peer", 2)
    assert not window.accept("peer", 2)
    assert window.accept("peer", 70)
    assert not window.accept("peer", 3)


def test_frame_reader_handles_partial_headers_and_payloads():
    """Framing reads the entire message even when the stream fragments it."""
    from trapninja.ha.transport import receive_frame

    sender, receiver = socket.socketpair()
    payload = b"authenticated-frame"
    sender.sendall(b"\x00\x00")

    def finish_send():
        sender.sendall(b"\x00" + bytes([len(payload)]) + payload)

    writer = threading.Thread(target=finish_send)
    writer.start()
    try:
        assert receive_frame(receiver) == payload
    finally:
        writer.join()
        sender.close()
        receiver.close()


def test_tls_contexts_require_tls13_and_client_certificates(tmp_path):
    """HA TLS contexts negotiate TLS 1.3 and require peer certificates."""
    from trapninja.ha.config import HAConfig
    from trapninja.ha.transport import create_tls_contexts

    certificate_path, key_path = _create_test_tls_files(tmp_path)
    config = HAConfig(
        tls_cert_file=str(certificate_path),
        tls_key_file=str(key_path),
        tls_ca_file=str(certificate_path),
    )
    server_context, client_context = create_tls_contexts(config)

    assert server_context.minimum_version == server_context.maximum_version
    assert server_context.minimum_version.name == "TLSv1_3"
    assert server_context.verify_mode == ssl.CERT_REQUIRED
    assert client_context.verify_mode == ssl.CERT_REQUIRED
    assert client_context.check_hostname is True

    server_raw, client_raw = socket.socketpair()
    server_tls = server_context.wrap_socket(
        server_raw,
        server_side=True,
        do_handshake_on_connect=False,
    )
    client_tls = client_context.wrap_socket(
        client_raw,
        server_hostname="localhost",
        do_handshake_on_connect=False,
    )
    errors = []

    def handshake(sock):
        try:
            sock.do_handshake()
        except Exception as error:
            errors.append(error)

    server_thread = threading.Thread(target=handshake, args=(server_tls,))
    client_thread = threading.Thread(target=handshake, args=(client_tls,))
    server_thread.start()
    client_thread.start()
    server_thread.join(timeout=5)
    client_thread.join(timeout=5)
    try:
        assert not server_thread.is_alive()
        assert not client_thread.is_alive()
        assert errors == []
        assert server_tls.version() == "TLSv1.3"
        assert client_tls.version() == "TLSv1.3"
    finally:
        server_tls.close()
        client_tls.close()
