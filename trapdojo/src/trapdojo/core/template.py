"""Build complete, patchable SNMPv2c notification templates."""

from dataclasses import dataclass

from .wire import IDENTITY_LENGTH, IDENTITY_OID, Identity


def _length(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _length(len(value)) + value


def _integer(value: int) -> bytes:
    if type(value) is not int or value < 0:
        raise ValueError("integer must be non-negative")
    result = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return b"\x00" + result if result[0] & 0x80 else result


def _base128(value: int) -> bytes:
    result = [value & 0x7f]
    value >>= 7
    while value:
        result.append((value & 0x7f) | 0x80)
        value >>= 7
    return bytes(reversed(result))


def _oid(value: str) -> bytes:
    try:
        parts = [int(part) for part in value.lstrip(".").split(".")]
    except ValueError as exc:
        raise ValueError(f"invalid OID: {value!r}") from exc
    if (len(parts) < 2 or parts[0] not in (0, 1, 2)
            or parts[1] < 0 or (parts[0] < 2 and parts[1] > 39)
            or any(part < 0 for part in parts)):
        raise ValueError(f"invalid OID: {value!r}")
    return _tlv(0x06, b"".join(_base128(n) for n in
                               [40 * parts[0] + parts[1], *parts[2:]]))


def _varbind(oid: str, value: bytes) -> bytes:
    return _tlv(0x30, _oid(oid) + value)


@dataclass(frozen=True)
class Template:
    """A complete notification and the offset of its identity value."""

    payload: bytes
    identity_offset: int
    identity_length: int
    template_id: int
    snmp_version: int = 2

    @property
    def approx_bytes(self) -> int:
        """Return the size of the encoded notification."""
        return len(self.payload)

    def patch(self, identity: Identity) -> bytes:
        """Return a notification with only its epoch, sequence and time changed."""
        encoded = identity.pack()
        original = self.payload[self.identity_offset:self.identity_offset + IDENTITY_LENGTH]
        if original[:24] != encoded[:24]:
            raise ValueError("identity patch cannot change the run, stream, version, or flags")
        payload = bytearray(self.payload)
        payload[self.identity_offset:self.identity_offset + IDENTITY_LENGTH] = encoded
        return bytes(payload)


def build_template(
    community: bytes,
    trap_oid: str,
    identity: Identity,
    template_id: int,
    vendor_varbinds: tuple[tuple[str, bytes], ...],
) -> Template:
    """Encode a v2c notification with three to eight OCTET STRING payloads."""
    if not isinstance(community, bytes) or not community:
        raise ValueError("community must be non-empty bytes")
    if type(template_id) is not int or template_id < 0:
        raise ValueError("template_id must be a non-negative integer")
    if not 3 <= len(vendor_varbinds) <= 8:
        raise ValueError("three to eight vendor varbinds are required")
    identity_value = identity.pack()
    identity_binding = _varbind(IDENTITY_OID, _tlv(0x04, identity_value))
    varbinds = [
        _varbind("1.3.6.1.2.1.1.3.0", _tlv(0x43, b"\x00")),
        _varbind("1.3.6.1.6.3.1.1.4.1.0", _oid(trap_oid)),
        identity_binding,
    ]
    for oid, value in vendor_varbinds:
        if oid.lstrip(".") == IDENTITY_OID or not isinstance(value, bytes):
            raise ValueError("vendor varbinds must have distinct non-identity OIDs and byte values")
        varbinds.append(_varbind(oid, _tlv(0x04, value)))
    varbind_body = b"".join(varbinds)
    varbind_list = _tlv(0x30, varbind_body)
    offset = (len(varbind_list) - len(varbind_body) + len(varbinds[0])
              + len(varbinds[1]) + len(identity_binding) - IDENTITY_LENGTH)
    pdu_prefix = b"\x02\x01\x00" * 3
    pdu_body = pdu_prefix + varbind_list
    pdu = _tlv(0xa7, pdu_body)
    offset += len(pdu) - len(pdu_body) + len(pdu_prefix)
    message_prefix = b"\x02\x01\x01" + _tlv(0x04, community)
    message_body = message_prefix + pdu
    payload = _tlv(0x30, message_body)
    offset += len(payload) - len(message_body) + len(message_prefix)
    return Template(payload, offset, IDENTITY_LENGTH, template_id)
