"""Managed replay workflows use shared routing but never production services or sockets."""

import dataclasses
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from fixtures.secrets import new_test_secret
from test_capture_catalogue import add_session, catalogue, ethernet, notification, tlv
from trapninja.recording.replay_pipeline import LabPipeline, authenticate_source
from trapninja.recording.replay_profile import read_profile, validate_profile
from trapninja.recording.replay_reader import DatagramReader
from trapninja.recording.replay_session import COUNTERS, check_safety, playback, run_session
from trapninja.recording.storage import atomic_write
from trapninja.recording.snmp import fields


def profile(**changes):
    """Provide an explicitly allowlisted, reserved lab-only destination."""
    return validate_profile({
        "schema_version": 1, "environment": "lab",
        "destinations": [["192.0.2.200", 1162]], "allowlist": [["192.0.2.200", 1162]],
        **changes,
    })


def saved_profile(tmp_path, **changes):
    """Write the same private profile format operators provision."""
    path = tmp_path / "lab.json"
    atomic_write(path, json.dumps(profile(**changes)))
    return path


@pytest.mark.parametrize("changes", [
    {"environment": "production"},
    {"blocked_dest": [["203.0.113.1", 162]]},
    {"redirected_destinations": {"unused": [["203.0.113.1", 162]]}},
    {"redirected_destinations": {"empty": []}},
    {"destinations": [["nms.example", 162]]},
    {"allowlist": []}, {"rate": 0}, {"rate": True}, {"rate": float("inf")},
    {"rate": 10**400}, {"max_gap_seconds": -1},
    {"sources": ["::1"]}, {"redirected_ips": {"192.0.2.1": "missing"}},
    {"blocked_traps": ["secret-not-an-oid"]}, {"ports": [True]},
    {"unknown": True},
])
def test_invalid_profiles_fail_closed(changes):
    """No route, including an unused one, can escape the explicit lab allowlist."""
    with pytest.raises(ValueError):
        profile(**changes)


def test_profile_permissions_and_source_filters(tmp_path):
    """Profiles are private and normalize source CIDRs without inheriting configuration."""
    path = saved_profile(tmp_path, sources=["192.0.2.10"], blocked_ips=["198.51.100.0/24"])
    assert read_profile(path)["sources"] == ["192.0.2.10/32"]
    path.chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        read_profile(path)


@pytest.mark.parametrize("changes,route", [
    ({}, "routed_default"),
    ({"redirected_ips": {"192.0.2.0/24": "lab"},
      "redirected_destinations": {"lab": [["192.0.2.200", 1162]]}}, "routed_redirected"),
    ({"redirected_oids": {"1.3.6.1.4.1.9.0.1": "lab"},
      "redirected_destinations": {"lab": [["192.0.2.200", 1162]]}}, "routed_redirected"),
    ({"blocked_traps": ["1.3.6.1.4.1.9.0.1"],
      "blocked_dest": [["192.0.2.200", 1162]]}, "blocked"),
])
def test_shared_routing_and_synchronous_send_outcomes(changes, route):
    """The existing pipeline applies OID/IP routes and blocked destinations before reporting sends."""
    counts = dict.fromkeys(COUNTERS, 0)
    pipeline = LabPipeline(profile(**changes), counts)
    payload = notification()
    with patch("trapninja.processing.forwarder.forward_packet", return_value=True) as send:
        pipeline.process("192.0.2.10", payload)
    send.assert_called_once_with("192.0.2.10", payload, [["192.0.2.200", 1162]])
    assert counts[route] == counts["udp_send_successes"] == 1


def test_failure_at_second_destination_is_not_success_shaped():
    """Partial UDP success reports the successful and failed destination independently."""
    endpoints = [["192.0.2.200", 1162], ["192.0.2.201", 1162]]
    counts = dict.fromkeys(COUNTERS, 0)
    pipeline = LabPipeline(profile(destinations=endpoints, allowlist=endpoints), counts)
    with patch("trapninja.processing.forwarder.forward_packet", side_effect=[True, False]):
        with pytest.raises(ValueError, match="forwarding failed"):
            pipeline.process("192.0.2.10", notification())
    assert counts["send_attempts"] == 2
    assert counts["udp_send_successes"] == counts["send_failures"] == 1


def test_sender_exception_is_sanitized_and_counted():
    """Unexpected sender exceptions cannot expose payload-derived details or escape failure counts."""
    counts = dict.fromkeys(COUNTERS, 0)
    with patch("trapninja.processing.forwarder.forward_packet", side_effect=OSError(new_test_secret())):
        with pytest.raises(ValueError, match="sender failed"):
            LabPipeline(profile(), counts).process("192.0.2.10", notification())
    assert counts["send_failures"] == counts["send_attempts"] == 1
    assert counts["udp_send_successes"] == 0


def test_ip_blocking_and_send_boundary():
    """Blocked IPs never send, and a late route mutation still cannot escape the allowlist."""
    counts = dict.fromkeys(COUNTERS, 0)
    pipeline = LabPipeline(profile(blocked_ips=["192.0.2.0/24"]), counts)
    with patch("trapninja.processing.forwarder.forward_packet") as send:
        pipeline.process("192.0.2.10", notification())
        send.assert_not_called()
        with pytest.raises(ValueError, match="allowlist"):
            pipeline._send("192.0.2.10", notification(), [["203.0.113.99", 162]])
    assert counts["blocked"] == counts["send_failures"] == 1


def test_real_child_dry_run_and_repeats(catalogue, tmp_path, monkeypatch):
    """A fresh interpreter verifies frames and routes without sockets, prod metrics or config."""
    monkeypatch.delenv("TRAPNINJA_REPLAY_ALLOW", raising=False)
    manifest = add_session(catalogue, [ethernet(notification()), ethernet(notification())])
    directory = catalogue.store.session_path(manifest["id"])
    before = {item.name: item.read_bytes() for item in directory.glob("*.pcap")}
    monkeypatch.delenv("PYTHONPATH", raising=False)
    report = run_session(catalogue.config, manifest["id"], saved_profile(tmp_path),
                         repeat=2, dry_run=True)
    assert report["status"] == "complete", report
    assert report["python_optimization"] == sys.flags.optimize
    counts = report["counts"]
    assert counts["processed"] == counts["selected"] == counts["would_send"] == 4
    assert counts["injected"] == counts["udp_send_successes"] == counts["send_attempts"] == 0
    assert counts["frames_remaining"] == counts["pending_selected"] == 0
    assert counts["passes_completed"] == 2
    assert before == {item.name: item.read_bytes() for item in directory.glob("*.pcap")}
    runs = catalogue.store.root / ".replay-runs"
    run = runs / report["run_id"]
    assert (run / "report.json").stat().st_mode & 0o777 == 0o600
    assert "trapninja_replay_processing_failures 0" in (run / "replay.prom").read_text()
    assert not Path(catalogue.config.metrics_directory).exists()
    assert len(catalogue.store.list_sessions()) == 1


def test_missing_v3_credentials_fails_without_passthrough(catalogue, tmp_path, monkeypatch):
    """Managed replay never sends original v3 bytes when source conversion is unavailable."""
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2] / "src"))
    manifest = add_session(catalogue, [ethernet(notification(3, encrypted=True))])
    report = run_session(catalogue.config, manifest["id"], saved_profile(tmp_path), dry_run=True)
    assert report["status"] == "failed"
    assert report["counts"]["processing_failures"] == 1
    assert report["counts"]["udp_send_successes"] == report["counts"]["would_send"] == 0


def fragments(payload):
    """Split a UDP datagram into valid, out-of-order-capable IPv4 fragments."""
    frame = ethernet(payload)
    ip = frame[14:]
    data = ip[20:]
    def part(offset, content, more):
        header = bytearray(ip[:20])
        header[2:4] = (20 + len(content)).to_bytes(2, "big")
        header[6:8] = (offset // 8 | (0x2000 if more else 0)).to_bytes(2, "big")
        return frame[:14] + bytes(header) + content
    return part(0, data[:24], True), part(24, data[24:], False)


def test_out_of_order_reassembly_and_incomplete_evidence():
    """Only complete, nonoverlapping fragment sets produce a UDP payload."""
    payload = notification()
    first, last = fragments(payload)
    reader = DatagramReader()
    assert reader.feed(1, last, len(last), 1) is None
    assert reader.feed(2, first, len(first), 1) == ("192.0.2.10", 162, payload)
    reader.finish()
    assert reader.reassembled == 1
    assert reader.buffered == 0
    reader.feed(3, first, len(first), 1)
    with pytest.raises(ValueError, match="incomplete"):
        reader.finish()
    with pytest.raises(ValueError, match="Overlapping"):
        reader.feed(4, first, len(first), 1)


def test_fragment_timeout_and_truncated_frames():
    """Capture-time bounds and truncation prevent partial or unbounded replay."""
    first, _ = fragments(notification())
    reader = DatagramReader()
    reader.feed(1, first, len(first), 1)
    with pytest.raises(ValueError, match="30 seconds"):
        reader.feed(30_000_002, first, len(first), 1)
    with pytest.raises(ValueError, match="Truncated"):
        DatagramReader().feed(0, first, len(first) + 1, 1)


@pytest.mark.parametrize("protocol,digest,width", [
    ("MD5", "md5", 12), ("SHA", "sha1", 12), ("SHA224", "sha224", 16),
    ("SHA256", "sha256", 24), ("SHA384", "sha384", 32), ("SHA512", "sha512", 48),
])
def test_captured_usm_authentication_and_tamper_rejection(protocol, digest, width):
    """Verify exact original BER bytes with RFC-specific digest truncation, including SHA-2."""
    from trapninja.snmpv3_decryption import _localize_key

    user = SimpleNamespace(engine_id=os.urandom(8).hex(), username=new_test_secret()[:20],
                           auth_passphrase=new_test_secret(), auth_protocol=protocol)
    integer = lambda number: tlv(2, bytes([number]))
    header = tlv(0x30, integer(1) + tlv(2, b"\x00\xff\xff") + tlv(4, b"\x01") + integer(3))
    usm = tlv(0x30, tlv(4, bytes.fromhex(user.engine_id)) + integer(1) + integer(1)
              + tlv(4, user.username.encode()) + tlv(4, bytes(width)) + tlv(4, b""))
    scoped = tlv(0x30, tlv(4, b"") + tlv(4, b"") + notification()[2:])
    unsigned = tlv(0x30, integer(3) + header + tlv(4, usm) + scoped)
    key = _localize_key(user.auth_passphrase, bytes.fromhex(user.engine_id), protocol)
    signature = hmac.new(key, unsigned, getattr(hashlib, digest)).digest()[:width]
    message = unsigned.replace(tlv(4, bytes(width)), tlv(4, signature), 1)
    authenticate_source(message, user)
    with pytest.raises(ValueError, match="authentication failed"):
        authenticate_source(message[:-1] + bytes([message[-1] ^ 1]), user)


def test_safety_gate_ignores_no_bypasses(monkeypatch):
    """Managed sessions reject environment overrides, even without a PID file."""
    monkeypatch.setenv("TRAPNINJA_REPLAY_ALLOW", "1")
    with pytest.raises(ValueError, match="prohibits"):
        check_safety()


@pytest.mark.parametrize("pid,kill_error", [("invalid", None), ("0", None), ("123", None),
                                          ("123", PermissionError())])
def test_safety_gate_blocks_live_or_uncertain_pid(pid, kill_error, monkeypatch):
    """Malformed, live and inaccessible PID state cannot authorize managed replay."""
    import io
    monkeypatch.delenv("TRAPNINJA_REPLAY_ALLOW", raising=False)
    with patch("pathlib.Path.is_symlink", return_value=False), \
         patch("pathlib.Path.open", return_value=io.StringIO(pid)), \
         patch("os.kill", side_effect=kill_error):
        with pytest.raises((ValueError, PermissionError)):
            check_safety()


def test_pacing_repeat_boundary_and_cancellation(catalogue, tmp_path, monkeypatch):
    """Pacing never exceeds the configured rate; cancellation reports unprocessed selected work."""
    manifest = add_session(catalogue, [ethernet(notification()), ethernet(notification())])
    stop = threading.Event()
    now = [0.0]
    waits = []

    def wait(delay):
        waits.append(delay)
        now[0] += delay
        return False

    def child(argv, **kwargs):
        directory = Path(argv[-1])
        return SimpleNamespace(wait=lambda: playback(directory, stop))

    with patch("trapninja.recording.replay_session.subprocess.Popen", side_effect=child), \
         patch("trapninja.recording.replay_session.time.monotonic", side_effect=lambda: now[0]), \
         patch.object(stop, "wait", side_effect=wait), \
         patch("trapninja.processing.forwarder.forward_packet", return_value=True):
        report = run_session(catalogue.config, manifest["id"], saved_profile(tmp_path),
                             repeat=2)
    assert report["status"] == "complete"
    assert waits == pytest.approx([1.0, 0.02, 1.0])
    assert report["pacing_seconds"] == pytest.approx(2.02)
    assert report["counts"]["processed"] == report["counts"]["injected"] == 4
    stop.clear()
    def cancel(delay):
        stop.set()
        return True
    with patch("trapninja.recording.replay_session.subprocess.Popen", side_effect=child), \
         patch.object(stop, "wait", side_effect=cancel), \
         patch("trapninja.processing.forwarder.forward_packet", return_value=True):
        report = run_session(catalogue.config, manifest["id"], saved_profile(tmp_path))
    assert report["status"] == "cancelled"
    assert report["counts"]["processed"] == 1
    assert report["counts"]["pending_selected"] == 1


def test_fragment_workflow_and_source_integrity(catalogue, tmp_path, monkeypatch):
    """Managed runs reassemble real PCAP fragments and refuse corrupt finalized evidence."""
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2] / "src"))
    manifest = add_session(catalogue, list(reversed(fragments(notification()))))
    path = saved_profile(tmp_path)
    report = run_session(catalogue.config, manifest["id"], path, dry_run=True)
    assert report["status"] == "complete"
    assert report["counts"]["frames_read"] == 2
    assert report["counts"]["reassembled_datagrams"] == report["counts"]["processed"] == 1
    segment = catalogue.store.session_path(manifest["id"]) / manifest["segments"][0]["filename"]
    segment.write_bytes(segment.read_bytes()[:-1] + b"\x00")
    with pytest.raises(ValueError, match="checksum"):
        run_session(catalogue.config, manifest["id"], path, dry_run=True)


def test_real_encrypted_v3_to_v2c_and_tamper_failure(catalogue, tmp_path, monkeypatch, capfd):
    """Authorized AES128/SHA256 captures convert through shared OID routing; bad HMAC never falls back."""
    from Crypto.Cipher import AES
    from trapninja.snmpv3_credentials import SNMPv3CredentialStore, SNMPv3User
    from trapninja.snmpv3_decryption import _localize_key

    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2] / "src"))
    credential_path = tmp_path / "authorized.json"
    user = SNMPv3User(
        username=new_test_secret()[:20], engine_id=os.urandom(8).hex(), auth_protocol="SHA256",
        auth_passphrase=new_test_secret(), priv_protocol="AES128", priv_passphrase=new_test_secret(),
    )
    store = SNMPv3CredentialStore(str(credential_path))
    success, _ = store.add_user(user)
    assert success
    integer = lambda number: tlv(2, bytes([number]))
    pdu = list(fields(list(fields(notification()))[0].data))[2]
    scoped = tlv(0x30, tlv(4, bytes.fromhex(user.engine_id)) + tlv(4, b"")
                 + tlv(pdu.tag, pdu.data))
    salt = os.urandom(8)
    iv = (1).to_bytes(4, "big") * 2 + salt
    key = _localize_key(user.priv_passphrase, bytes.fromhex(user.engine_id), "SHA256")[:16]
    encrypted = AES.new(key, AES.MODE_CFB, iv, segment_size=128).encrypt(scoped)
    header = tlv(0x30, integer(1) + tlv(2, b"\x00\xff\xff") + tlv(4, b"\x03") + integer(3))
    usm = tlv(0x30, tlv(4, bytes.fromhex(user.engine_id)) + integer(1) + integer(1)
              + tlv(4, user.username.encode()) + tlv(4, bytes(24)) + tlv(4, salt))
    unsigned = tlv(0x30, integer(3) + header + tlv(4, usm) + tlv(4, encrypted))
    auth_key = _localize_key(user.auth_passphrase, bytes.fromhex(user.engine_id), "SHA256")
    signature = hmac.new(auth_key, unsigned, hashlib.sha256).digest()[:24]
    payload = unsigned.replace(tlv(4, bytes(24)), tlv(4, signature), 1)
    good = add_session(catalogue, [ethernet(payload)])
    path = saved_profile(tmp_path, credentials_file=str(credential_path),
                         redirected_oids={"1.3.6.1.4.1.9.0.1": "converted"},
                         redirected_destinations={"converted": [["192.0.2.200", 1162]]})
    capfd.readouterr()
    report = run_session(catalogue.config, good["id"], path, dry_run=True)
    assert report["status"] == "complete", report
    assert report["counts"]["v3_converted"] == report["counts"]["routed_redirected"] == 1
    bad = add_session(catalogue, [ethernet(payload[:-1] + bytes([payload[-1] ^ 1]))])
    report = run_session(catalogue.config, bad["id"], path, dry_run=True)
    assert report["status"] == "failed"
    assert report["counts"]["would_send"] == report["counts"]["v3_converted"] == 0
    output = capfd.readouterr()
    leaked = any(value in output.out + output.err for value in
                 (user.username, user.auth_passphrase, user.priv_passphrase))
    assert not leaked


def test_session_parser_requires_profile_and_disallows_regeneration():
    """Managed session options cannot pick up legacy regeneration or safety bypass flags."""
    from trapninja.cli.parsers import create_argument_parser

    parser = create_argument_parser()
    args = parser.parse_args(["replay", "session", "local-id", "--test-profile", "/lab.json",
                              "--dry-run", "--repeat", "2"])
    assert args.command == "session" and args.repeat == 2 and args.dry_run
    with pytest.raises(SystemExit):
        parser.parse_args(["replay", "session", "local-id"])
    with pytest.raises(SystemExit):
        parser.parse_args(["replay", "session", "local-id", "--test-profile", "/lab.json",
                           "--regenerate-v3"])


@pytest.mark.parametrize("timing,gap,expected", [
    ("compressed", 3600, 1.0), ("original", 3600, 3600.0), ("compressed", 0, 0.02),
])
def test_exact_gap_and_rate_policy(catalogue, tmp_path, timing, gap, expected):
    """Verify hour-long gaps compress to exactly one second and bursts remain capped at 50/s."""
    manifest = add_session(catalogue, [ethernet(notification()), ethernet(notification())])
    directory = catalogue.store.session_path(manifest["id"])
    segment = directory / manifest["segments"][0]["filename"]
    data = bytearray(segment.read_bytes())
    second_record = 24 + 16 + struct.unpack_from("<I", data, 32)[0]
    struct.pack_into("<I", data, second_record, 10 + gap)
    segment.write_bytes(data)
    manifest["segments"][0]["sha256"] = hashlib.sha256(data).hexdigest()
    catalogue.store.save(manifest)
    stop = threading.Event()
    waits = []
    def wait(delay):
        waits.append(delay)
        return False
    def child(argv, **kwargs):
        return SimpleNamespace(wait=lambda: playback(Path(argv[-1]), stop))
    with patch("trapninja.recording.replay_session.subprocess.Popen", side_effect=child), \
         patch("trapninja.recording.replay_session.time.monotonic", return_value=0.0), \
         patch.object(stop, "wait", side_effect=wait), \
         patch("trapninja.processing.forwarder.forward_packet", return_value=True):
        report = run_session(catalogue.config, manifest["id"], saved_profile(tmp_path, timing=timing))
    assert report["status"] == "complete", report
    assert waits == pytest.approx([expected])


def test_v1_uses_existing_slow_path_without_payload_changes():
    """A managed v1 replay preserves the original PDU through shared parsing and forwarding."""
    counts = dict.fromkeys(COUNTERS, 0)
    payload = notification(0)
    with patch("trapninja.processing.forwarder.forward_packet", return_value=True) as send:
        LabPipeline(profile(), counts).process("192.0.2.10", payload)
    send.assert_called_once_with("192.0.2.10", payload, [["192.0.2.200", 1162]])


def test_actual_session_cli_json_workflow(catalogue, tmp_path):
    """The real CLI and child load on-disk settings and emit one usable JSON report."""
    manifest = add_session(catalogue, [ethernet(notification())])
    config_directory = tmp_path / "config"
    config_directory.mkdir(mode=0o700)
    atomic_write(config_directory / "capture_sessions.json",
                 json.dumps(dataclasses.asdict(catalogue.config)))
    source_directory = Path(__file__).resolve().parents[2] / "src"
    result = subprocess.run(
        [sys.executable, "-m", "trapninja.main", "--config-dir", str(config_directory),
         "--json", "replay", "session", manifest["id"], "--test-profile",
         str(saved_profile(tmp_path)), "--dry-run"],
        env={**os.environ, "PYTHONPATH": str(source_directory),
             "TRAPNINJA_CONFIG": str(config_directory)},
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "complete"
    assert report["counts"]["processed"] == report["counts"]["would_send"] == 1
    assert report["effective_profile"]["destinations"] == [["192.0.2.200", 1162]]


def test_offline_fragment_bounds_at_exact_thresholds():
    """The 65th pending datagram and 129th fragment fail without growing the buffers."""
    first, _ = fragments(notification())
    reader = DatagramReader()
    for identifier in range(64):
        frame = bytearray(first)
        frame[18:20] = identifier.to_bytes(2, "big")
        reader.feed(identifier, bytes(frame), len(frame), 1)
    frame[18:20] = (64).to_bytes(2, "big")
    with pytest.raises(ValueError, match="64 pending"):
        reader.feed(64, bytes(frame), len(frame), 1)
    assert len(reader.pending) == 64
    reader = DatagramReader()
    for offset in range(129):
        frame = bytearray(first[:42])
        frame[16:18] = (28).to_bytes(2, "big")
        frame[20:22] = (0x2000 | offset).to_bytes(2, "big")
        if offset < 128:
            assert reader.feed(offset, bytes(frame), len(frame), 1) is None
        else:
            with pytest.raises(ValueError, match="excessive"):
                reader.feed(offset, bytes(frame), len(frame), 1)
    assert reader.buffered == 128 * 8


@pytest.mark.parametrize("repeat", [0, -1, 1001, True])
def test_unbounded_or_invalid_repeats_are_rejected(catalogue, tmp_path, repeat):
    """Repeat validation fails before creating a run or reading profile/source paths."""
    with pytest.raises(ValueError, match="repeat"):
        run_session(catalogue.config, "invalid-source", tmp_path / "absent", repeat=repeat)
