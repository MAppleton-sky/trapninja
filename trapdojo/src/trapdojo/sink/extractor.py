"""Length-bounded SNMPv2c notification identity extraction."""

from dataclasses import dataclass

from trapdojo.core.template import _oid
from trapdojo.core.wire import IDENTITY_OID, Identity

_IDENTITY_OID = _oid(IDENTITY_OID)
_MANDATORY_OIDS = (_oid("1.3.6.1.2.1.1.3.0"), _oid("1.3.6.1.6.3.1.1.4.1.0"))


class RejectedDatagram(ValueError):
    """A datagram that cannot safely be counted as a delivery."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def _tlv(data: memoryview, offset: int, end: int) -> tuple[int, int, int]:
    if offset + 2 > end:
        raise RejectedDatagram("ber_malformed")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        size = length & 0x7f
        if size == 0 or size > 4 or offset + size > end or data[offset] == 0:
            raise RejectedDatagram("ber_malformed")
        length = int.from_bytes(data[offset:offset + size], "big")
        if length < 128:
            raise RejectedDatagram("ber_malformed")
        offset += size
    if length > end - offset:
        raise RejectedDatagram("ber_malformed")
    return tag, offset, offset + length


def _expect(data: memoryview, offset: int, end: int, expected: int) -> tuple[int, int]:
    tag, start, stop = _tlv(data, offset, end)
    if tag != expected:
        raise RejectedDatagram("ber_malformed")
    return start, stop


def _validate_oid(value: memoryview) -> None:
    if not value:
        raise RejectedDatagram("ber_malformed")
    at_start = True
    for octet in value:
        if at_start and octet == 0x80:
            raise RejectedDatagram("ber_malformed")
        at_start = not bool(octet & 0x80)
    if not at_start:
        raise RejectedDatagram("ber_malformed")


def _validate_value(tag: int, value: memoryview) -> None:
    if tag == 0x06:
        _validate_oid(value)
    elif tag == 0x05:
        if value:
            raise RejectedDatagram("ber_malformed")
    elif tag == 0x40:
        if len(value) != 4:
            raise RejectedDatagram("ber_malformed")
    elif tag in (0x02, 0x41, 0x42, 0x43, 0x46):
        if not value:
            raise RejectedDatagram("ber_malformed")
        if tag != 0x02 and value[0] & 0x80:
            raise RejectedDatagram("ber_malformed")
    elif tag not in (0x04, 0x44):
        raise RejectedDatagram("ber_malformed")


@dataclass(frozen=True)
class ExpectedIdentity:
    """Run and stream declarations against which identities are checked."""

    run_token: bytes
    streams: frozenset[tuple[int, int]]
    epochs: frozenset[int]
    max_sequence: int

    def __post_init__(self) -> None:
        if not isinstance(self.run_token, bytes) or len(self.run_token) != 16:
            raise ValueError("run token must contain 16 bytes")
        if not self.streams or not self.epochs:
            raise ValueError("at least one declared stream and epoch is required")
        if type(self.max_sequence) is not int or not 1 <= self.max_sequence < 1 << 64:
            raise ValueError("maximum sequence is outside the wire range")


def extract_identity(packet: bytes | memoryview, expected: ExpectedIdentity) -> Identity:
    """Extract one declared identity from a complete, bounded v2c trap."""
    data = memoryview(packet)
    start, end = _expect(data, 0, len(data), 0x30)
    if end != len(data):
        raise RejectedDatagram("ber_malformed")
    vstart, vend = _expect(data, start, end, 0x02)
    if bytes(data[vstart:vend]) != b"\x01":
        raise RejectedDatagram("snmp_version")
    _, community_end = _expect(data, vend, end, 0x04)
    pdu_start, pdu_end = _expect(data, community_end, end, 0xa7)
    if pdu_end != end:
        raise RejectedDatagram("ber_malformed")
    cursor = pdu_start
    for index in range(3):
        integer_start, cursor = _expect(data, cursor, pdu_end, 0x02)
        if integer_start == cursor:
            raise RejectedDatagram("ber_malformed")
        if index and bytes(data[integer_start:cursor]) != b"\x00":
            raise RejectedDatagram("ber_malformed")
    cursor, list_end = _expect(data, cursor, pdu_end, 0x30)
    if list_end != pdu_end:
        raise RejectedDatagram("ber_malformed")
    identity_bytes = None
    index = 0
    while cursor < list_end:
        binding_start, binding_end = _expect(data, cursor, list_end, 0x30)
        oid_start, oid_end = _expect(data, binding_start, binding_end, 0x06)
        _validate_oid(data[oid_start:oid_end])
        tag, value_start, value_end = _tlv(data, oid_end, binding_end)
        if value_end != binding_end:
            raise RejectedDatagram("ber_malformed")
        value = data[value_start:value_end]
        _validate_value(tag, value)
        if index < 2 and (
            bytes(data[binding_start:oid_end]) != _MANDATORY_OIDS[index]
            or tag != (0x43 if index == 0 else 0x06)
        ):
            raise RejectedDatagram("ber_malformed")
        if bytes(data[binding_start:oid_end]) == _IDENTITY_OID:
            if identity_bytes is not None:
                raise RejectedDatagram("duplicate_identity")
            if tag != 0x04 or value_end - value_start != 48:
                raise RejectedDatagram("identity_length")
            identity_bytes = bytes(data[value_start:value_end])
        cursor = binding_end
        index += 1
    if index < 2:
        raise RejectedDatagram("ber_malformed")
    if identity_bytes is None:
        raise RejectedDatagram("missing_identity")
    try:
        identity = Identity.unpack(identity_bytes)
    except ValueError as exc:
        raise RejectedDatagram("invalid_identity") from exc
    if identity.run_token != expected.run_token:
        raise RejectedDatagram("wrong_run")
    if (identity.generator_id, identity.stream_id) not in expected.streams:
        raise RejectedDatagram("unknown_stream")
    if identity.epoch_id not in expected.epochs:
        raise RejectedDatagram("unknown_epoch")
    if identity.seq > expected.max_sequence:
        raise RejectedDatagram("sequence_out_of_range")
    return identity
