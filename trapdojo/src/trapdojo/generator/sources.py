"""Validate and select explicitly authorised spoofed IPv4 sources."""

from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import AddressValueError, IPv4Address


@dataclass(frozen=True)
class SourcePool:
    """A fixed, independently approved list of spoofed source addresses."""

    addresses: tuple[IPv4Address, ...]
    approved: tuple[IPv4Address, ...]

    def __post_init__(self) -> None:
        for addresses in (self.addresses, self.approved):
            if not isinstance(addresses, tuple) or not addresses:
                raise ValueError("source pool and approval must contain IPv4 addresses")
            if (any(not isinstance(address, IPv4Address) or address.is_unspecified
                    or address.is_multicast or address.is_loopback or int(address) == 0xffffffff
                    for address in addresses)
                    or len(set(addresses)) != len(addresses)):
                raise ValueError("source lists must contain unique usable IPv4 addresses")
        if not set(self.addresses).issubset(self.approved):
            raise ValueError("requested sources not in approved lab inventory")

    @classmethod
    def from_lists(cls, requested: Sequence[str], approved: Sequence[str]) -> "SourcePool":
        """Validate requested addresses against the lab's explicit approved list."""
        def parse(values: Sequence[str], label: str) -> tuple[IPv4Address, ...]:
            if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
                raise ValueError(f"{label} must be a non-empty list of IPv4 addresses")
            if not values:
                raise ValueError(f"{label} must be a non-empty list of IPv4 addresses")
            addresses = []
            for value in values:
                if not isinstance(value, str):
                    raise ValueError(f"{label} entries must be IPv4 address strings")
                try:
                    address = IPv4Address(value)
                except AddressValueError as exc:
                    raise ValueError(f"invalid IPv4 address in {label}: {value!r}") from exc
                if (address.is_unspecified or address.is_multicast or address.is_loopback
                        or int(address) == 0xffffffff):
                    raise ValueError(f"{label} contains an unsuitable source address: {address}")
                addresses.append(address)
            if len(set(addresses)) != len(addresses):
                raise ValueError(f"{label} contains duplicate addresses")
            return tuple(addresses)

        wanted = parse(requested, "requested source list")
        allowed = parse(approved, "approved source list")
        approved_set = set(allowed)
        missing = [str(address) for address in wanted if address not in approved_set]
        if missing:
            raise ValueError(f"requested sources not in approved lab inventory: {', '.join(missing)}")
        return cls(wanted, allowed)

    def select(self, sequence: int) -> IPv4Address:
        """Choose an address deterministically in round-robin sequence order."""
        if type(sequence) is not int or sequence < 1:
            raise ValueError("sequence must be a positive integer")
        return self.addresses[(sequence - 1) % len(self.addresses)]
