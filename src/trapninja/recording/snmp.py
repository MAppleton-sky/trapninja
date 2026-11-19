"""Bounded structural SNMP inspection; never return communities, USM fields or values."""

from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class Field:
    """One bounded BER field, with no decoding or string conversion of its contents."""

    tag: int
    data: bytes


def fields(data: bytes) -> Iterator[Field]:
    """Read definite-length BER fields with bounded lengths and field counts."""
    offset = 0
    count = 0
    while offset < len(data):
        count += 1
        if count > 512 or offset + 2 > len(data):
            raise ValueError("Invalid or excessive SNMP fields")
        tag, length = data[offset : offset + 2]
        offset += 2
        if length & 128:
            size = length & 127
            if not 1 <= size <= 4 or offset + size > len(data):
                raise ValueError("Invalid SNMP field length")
            length = int.from_bytes(data[offset : offset + size], "big")
            offset += size
        if offset + length > len(data):
            raise ValueError("Incomplete SNMP field")
        yield Field(tag, data[offset : offset + length])
        offset += length


def children(field: Field, tag: int, count: int) -> list[Field]:
    """Require the expected container tag and exact number of child fields."""
    result = list(fields(field.data)) if field.tag == tag else []
    if len(result) != count:
        raise ValueError("Invalid SNMP container")
    return result


def integer(field: Field) -> int:
    """Read a small nonnegative ASN.1 INTEGER without rendering its bytes."""
    if field.tag != 2 or not 1 <= len(field.data) <= 5 or field.data[0] & 128:
        raise ValueError("Invalid SNMP integer")
    return int.from_bytes(field.data, "big")


def oid(field: Field) -> str:
    """Decode bounded BER OID subidentifiers, including multi-octet first subidentifiers."""
    if field.tag != 6 or not field.data or len(field.data) > 640:
        raise ValueError("Invalid SNMP object identifier")
    parts = []
    value = 0
    width = 0
    for byte in field.data:
        if width == 0 and byte == 0x80:
            raise ValueError("Nonminimal SNMP object identifier")
        value = (value << 7) | (byte & 127)
        width += 1
        if width > 5 or value > 4294967375:
            raise ValueError("Oversized SNMP object identifier")
        if not byte & 128:
            parts.append(value)
            value = width = 0
    if width or not parts or len(parts) > 127:
        raise ValueError("Incomplete or excessive SNMP object identifier")
    first = min(parts[0] // 40, 2)
    result = [first, parts[0] - first * 40, *parts[1:]]
    if any(part > 4294967295 for part in result):
        raise ValueError("Oversized SNMP object identifier component")
    return ".".join(map(str, result))


def inspect_snmp(payload: bytes) -> tuple[str, str | None, bool]:
    """Return version, observable notification OID and privacy flag; never decrypt v3."""
    outer = list(fields(payload))
    if len(outer) != 1 or outer[0].tag != 0x30:
        raise ValueError("Invalid SNMP message")
    message = list(fields(outer[0].data))
    if not message:
        raise ValueError("Empty SNMP message")
    version = integer(message[0])
    if version in (0, 1):
        if len(message) != 3 or message[1].tag != 4:
            raise ValueError("Invalid community SNMP message")
        pdu = message[2]
        if version == 0:
            trap = children(pdu, 0xA4, 6)
            enterprise = oid(trap[0])
            generic, specific = integer(trap[2]), integer(trap[3])
            ticks = trap[4].data
            if (
                generic > 6
                or specific > 2147483647
                or trap[1].tag != 0x40
                or len(trap[1].data) != 4
                or trap[4].tag != 0x43
                or not 1 <= len(ticks) <= 5
                or ticks[0] & 128
                or int.from_bytes(ticks, "big") > 4294967295
                or trap[5].tag != 0x30
            ):
                raise ValueError("Invalid SNMPv1 trap")
            for binding in fields(trap[5].data):
                key, _value = children(binding, 0x30, 2)
                oid(key)
            # RFC 3584 section 3.1: enterpriseSpecific is enterprise.0.specific.
            name = (
                f"{enterprise}.0.{specific}" if generic == 6 else f"1.3.6.1.6.3.1.1.5.{generic + 1}"
            )
            return "v1", name, False
        label = "v2c"
    elif version == 3:
        if len(message) != 4 or message[2].tag != 4:
            raise ValueError("Invalid SNMPv3 message")
        header = children(message[1], 0x30, 4)
        if header[2].tag != 4 or len(header[2].data) != 1:
            raise ValueError("Invalid SNMPv3 flags")
        flags = header[2].data[0]
        if (
            integer(header[0]) > 2147483647
            or not 484 <= integer(header[1]) <= 2147483647
            or integer(header[3]) < 1
            or flags & ~7
            or (flags & 2 and not flags & 1)
        ):
            raise ValueError("Invalid SNMPv3 header/security level")
        encrypted = bool(flags & 2)
        if encrypted:
            if message[3].tag != 4:
                raise ValueError("Invalid encrypted SNMPv3 data")
            return "v3", None, True
        scoped = children(message[3], 0x30, 3)
        if scoped[0].tag != 4 or scoped[1].tag != 4:
            raise ValueError("Invalid SNMPv3 scoped data")
        pdu = scoped[2]
        label = "v3"
    else:
        raise ValueError("Unsupported SNMP version")
    if pdu.tag not in (0xA7, 0xA6):
        raise ValueError("Not an SNMP notification")
    request, error, index, bindings = children(pdu, pdu.tag, 4)
    if (
        request.tag != 2
        or not 1 <= len(request.data) <= 4
        or integer(error) != 0
        or integer(index) != 0
        or bindings.tag != 0x30
    ):
        raise ValueError("Invalid notification bindings")
    for binding in fields(bindings.data):
        key, value = children(binding, 0x30, 2)
        if oid(key) == "1.3.6.1.6.3.1.1.4.1.0":
            return label, oid(value), False
    return label, None, False
