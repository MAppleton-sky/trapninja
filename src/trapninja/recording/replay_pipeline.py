"""Replay-only adapter around the existing parsing, filtering and routing methods."""

import hashlib
import hmac
import os
from pathlib import Path
from typing import TYPE_CHECKING

from ..processing.packet_handler import PacketHandler, _is_ip_blocked_by_range
from .replay_profile import ReplayError, routing_config
from .snmp import children, fields, inspect_snmp, integer
from .storage import open_private

if TYPE_CHECKING:
    from ..snmpv3_credentials import SNMPv3User
    from ..snmpv3_decryption import SNMPv3Decryptor


def _span(data: bytes, offset: int) -> tuple[int, int, int]:
    """Locate a definite BER value in the original message for HMAC verification."""
    if offset + 2 > len(data):
        raise ValueError("Invalid SNMPv3 security structure")
    tag, length = data[offset:offset + 2]
    offset += 2
    if length & 128:
        width = length & 127
        if not 1 <= width <= 4 or offset + width > len(data):
            raise ValueError("Invalid SNMPv3 security length")
        length = int.from_bytes(data[offset:offset + width], "big")
        offset += width
    if offset + length > len(data):
        raise ValueError("Truncated SNMPv3 security field")
    return tag, offset, offset + length


def authenticate_source(payload: bytes, user: "SNMPv3User") -> None:
    """Verify captured USM authentication without imposing live timeliness on old evidence."""
    message = list(fields(payload))[0]
    parts = children(message, 0x30, 4)
    header = children(parts[1], 0x30, 4)
    if integer(header[3]) != 3:
        raise ReplayError("Managed SNMPv3 conversion requires USM security model 3")
    flags = header[2].data[0]
    usm = children(list(fields(parts[2].data))[0], 0x30, 6)
    if (
        usm[0].tag != 4 or usm[3].tag != 4 or usm[4].tag != 4
        or usm[0].data.hex() != user.engine_id.lower()
        or usm[3].data != user.username.encode("utf-8")
    ):
        raise ReplayError("SNMPv3 source credentials do not match the captured USM identity")
    algorithms = {
        "MD5": ("md5", 12), "SHA": ("sha1", 12), "SHA224": ("sha224", 16),
        "SHA256": ("sha256", 24), "SHA384": ("sha384", 32), "SHA512": ("sha512", 48),
    }
    if not flags & 1:
        if user.auth_protocol.upper() != "NONE" or usm[4].data:
            raise ReplayError("SNMPv3 source authentication level does not match credentials")
        return
    algorithm = algorithms.get(user.auth_protocol.upper())
    if algorithm is None or len(usm[4].data) != algorithm[1]:
        raise ReplayError("Unsupported or mismatched SNMPv3 authentication parameters")
    _, outer, _ = _span(payload, 0)
    position = outer
    for _ in range(2):
        _, _, position = _span(payload, position)
    tag, security, _ = _span(payload, position)
    if tag != 4:
        raise ValueError("Invalid SNMPv3 USM field")
    _, position, _ = _span(payload, security)
    for _ in range(4):
        _, _, position = _span(payload, position)
    _, start, end = _span(payload, position)
    if payload[start:end] != usm[4].data:
        raise ValueError("Invalid SNMPv3 authentication field boundaries")
    from ..snmpv3_decryption import _localize_key

    key = _localize_key(user.auth_passphrase, usm[0].data, user.auth_protocol.upper())
    unsigned = payload[:start] + bytes(end - start) + payload[end:]
    expected = hmac.new(key, unsigned, getattr(hashlib, algorithm[0])).digest()[:algorithm[1]]
    if not hmac.compare_digest(expected, usm[4].data):
        raise ReplayError("SNMPv3 source authentication failed; check authorized capture credentials")


class LabPipeline(PacketHandler):
    """Run shared routing synchronously without live HA, cache or statistics initialization."""

    def __init__(self, profile: dict, counts: dict, dry_run: bool = False) -> None:
        self.profile = profile
        self.config = routing_config(profile)
        self.counts = counts
        self.allowlist = {tuple(item) for item in profile["allowlist"]}
        self.decryptor: "SNMPv3Decryptor | None" = None
        self.raw_bindings: bytes | None = None
        self.worker_id = "lab-replay"
        self.handled = False
        self.dry_run = dry_run

    def _record_granular_stats(
        self, source_ip: str, oid: str | None = None,
        action: str = "forwarded", destination: str | None = None,
    ) -> None:
        self.handled = True
        if action == "blocked":
            self.counts["blocked"] += 1

    def _send(self, source_ip: str, payload: bytes, destinations: list) -> None:
        for endpoint in destinations:
            if tuple(endpoint) not in self.allowlist:
                self.counts["send_failures"] += 1
                raise ReplayError("Replay send boundary rejected a destination outside the lab allowlist")
            if self.dry_run:
                self.counts["would_send"] += 1
                continue
            from ..processing.forwarder import forward_packet

            self.counts["send_attempts"] += 1
            try:
                sent = forward_packet(source_ip, payload, [endpoint])
            except Exception:
                self.counts["send_failures"] += 1
                raise ReplayError(
                    "Lab forwarding sender failed; check socket privileges and lab routing"
                ) from None
            if not sent:
                self.counts["send_failures"] += 1
                raise ReplayError("Lab forwarding failed; check receiver routing and socket privileges")
            self.counts["udp_send_successes"] += 1

    def _forward_blocked(self, source_ip: str, payload: bytes, destinations: list) -> None:
        self._send(source_ip, payload, destinations)

    def _complete_forward(
        self, source_ip: str, payload: bytes, destinations: list,
        trap_oid: str | None = None, destination_tag: str = "default", action: str = "forwarded",
    ) -> None:
        if not destinations:
            raise ReplayError("Lab route has no destinations; fix the replay profile")
        self.handled = True
        self._send(source_ip, payload, destinations)
        self.counts["routed_default" if action == "forwarded" else "routed_redirected"] += 1

    def convert_v3(self, payload: bytes) -> bytes:
        """Use authorized source credentials and existing conversion, never original-byte fallback."""
        from ..snmpv3_credentials import SNMPv3CredentialStore
        from ..snmpv3_decryption import (
            PYSNMP_AVAILABLE, SNMPv3Decryptor, extract_engine_id_from_bytes,
            extract_username_from_bytes,
        )

        if not PYSNMP_AVAILABLE:
            raise ReplayError("SNMPv3 replay requires the bundled pysnmp dependency")
        if self.decryptor is None:
            path = self.profile["credentials_file"]
            if path is None:
                raise ReplayError("SNMPv3 replay requires an explicit encrypted credentials_file in the lab profile")
            descriptor = open_private(Path(path), os.O_RDONLY)
            os.close(descriptor)
            owner = self

            class EvidenceDecryptor(SNMPv3Decryptor):
                """Retain the original varbind encoding to detect lossy legacy conversion."""

                def _parse_scoped_pdu(self, data: bytes) -> dict | None:
                    _, _, end = _span(data, 0)
                    scoped = children(list(fields(data[:end]))[0], 0x30, 3)
                    pdu_fields = children(scoped[2], 0xA7, 4)
                    owner.raw_bindings = pdu_fields[3].data
                    return super()._parse_scoped_pdu(data)

            self.decryptor = EvidenceDecryptor(SNMPv3CredentialStore(path))
        engine = extract_engine_id_from_bytes(payload)
        username = extract_username_from_bytes(payload)
        users = self.decryptor.credential_store.get_users_for_engine(engine or "")
        user = next((item for item in users if item.username == username), None)
        if user is None:
            raise ReplayError("No matching source credentials for captured SNMPv3 trap")
        authenticate_source(payload, user)
        self.raw_bindings = None
        # Select only the authenticated user; do not try unrelated USM users on failure.
        trap = self.decryptor._try_decrypt_with_user(payload, engine, user)
        if trap is None:
            raise ReplayError("Captured SNMPv3 decryption failed; check authorized source privacy settings")
        converted = self.decryptor.convert_to_snmpv2c(trap)
        if not converted or inspect_snmp(converted)[0] != "v2c":
            raise ReplayError("Captured SNMPv3 conversion failed; original bytes will not be sent")
        pdu = list(fields(list(fields(converted))[0].data))[2]
        bindings = children(pdu, 0xA7, 4)[3]
        if (
            len(list(fields(bindings.data))) != len(trap.get("varbinds", []))
            or bindings.data != self.raw_bindings
        ):
            raise ReplayError("SNMPv3 conversion changed varbind encoding; preserve the capture for investigation")
        self.counts["v3_converted"] += 1
        return converted

    def process(self, source_ip: str, payload: bytes) -> None:
        """Apply shared IP filters, v3 conversion and normal OID/routing paths."""
        self.handled = False
        if _is_ip_blocked_by_range(source_ip, self.config["blocked_ip_ranges"]):
            self._record_granular_stats(source_ip, action="blocked")
            return
        version, trap_oid, _ = inspect_snmp(payload)
        if version == "v3":
            payload = self.convert_v3(payload)
            _, trap_oid, _ = inspect_snmp(payload)
            version = "v2c"
        if version == "v2c":
            self._process_v2c_payload(source_ip, payload, self.config, trap_oid)
        else:
            self._process_slow_path({"src_ip": source_ip, "payload": payload}, self.config)
        if not self.handled:
            raise ReplayError("Lab routing produced no processing outcome; check the lab profile")
