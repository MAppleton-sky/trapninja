"""Byte-exact TrapDojo v2 identity encoding."""

from dataclasses import dataclass
import struct

WIRE_VERSION = 2
IDENTITY_OID = "1.3.6.1.3.5850.1.1"
IDENTITY_LENGTH = 48
NO_TIMESTAMP = -(1 << 63)
_IDENTITY = struct.Struct(">HH16sHHIQq4s")


@dataclass(frozen=True)
class EpochScope:
    """Run and epoch to which a set of accounting evidence belongs."""

    run_token: bytes
    epoch_id: int

    def __post_init__(self) -> None:
        if not isinstance(self.run_token, bytes) or len(self.run_token) != 16:
            raise ValueError("run_token must be exactly 16 bytes")
        if type(self.epoch_id) is not int or not 0 <= self.epoch_id < (1 << 32):
            raise ValueError("epoch_id is outside its wire range")


@dataclass(frozen=True)
class Identity:
    """Identity carried in a TrapDojo SNMP notification."""

    run_token: bytes
    generator_id: int
    stream_id: int
    epoch_id: int
    seq: int
    send_ts_tai_ns: int | None = None

    def pack(self) -> bytes:
        """Validate and encode the identity in network byte order."""
        if not isinstance(self.run_token, bytes) or len(self.run_token) != 16:
            raise ValueError("run_token must be exactly 16 bytes")
        for name, value, maximum in (
            ("generator_id", self.generator_id, (1 << 16) - 1),
            ("stream_id", self.stream_id, (1 << 16) - 1),
            ("epoch_id", self.epoch_id, (1 << 32) - 1),
            ("seq", self.seq, (1 << 64) - 1),
        ):
            if type(value) is not int or not 0 <= value <= maximum:
                raise ValueError(f"{name} must be an unsigned integer at most {maximum}")
        if self.seq == 0:
            raise ValueError("seq must start at 1")
        timestamp = self.send_ts_tai_ns
        if timestamp is not None and (
            type(timestamp) is not int or not NO_TIMESTAMP < timestamp < (1 << 63)
        ):
            raise ValueError("send_ts_tai_ns must be a signed 64-bit timestamp")
        return _IDENTITY.pack(
            WIRE_VERSION, int(timestamp is not None), self.run_token,
            self.generator_id, self.stream_id, self.epoch_id, self.seq,
            NO_TIMESTAMP if timestamp is None else timestamp, b"TDJ2",
        )

    @classmethod
    def unpack(cls, data: bytes) -> "Identity":
        """Decode a strict v2 identity, rejecting reserved bits and bad markers."""
        if len(data) != IDENTITY_LENGTH:
            raise ValueError("identity must contain exactly 48 bytes")
        version, flags, token, generator, stream, epoch, seq, timestamp, marker = (
            _IDENTITY.unpack(data)
        )
        if version != WIRE_VERSION or flags & ~1 or marker != b"TDJ2":
            raise ValueError("unsupported or invalid identity header")
        if (flags == 0) != (timestamp == NO_TIMESTAMP):
            raise ValueError("timestamp flag and value disagree")
        identity = cls(token, generator, stream, epoch, seq,
                       timestamp if flags else None)
        identity.pack()
        return identity
