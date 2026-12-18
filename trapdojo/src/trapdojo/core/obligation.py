"""Synthetic v2c routing decisions and delivery obligations."""

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from types import MappingProxyType
from typing import Mapping

from .ledger import SuccessfulSequenceLedger, snapshot_epoch_ledgers
from .wire import EpochScope, Identity


@dataclass(frozen=True)
class TrapKey:
    """Identity of a sent trap, excluding its optional timestamp."""

    run_token: bytes
    generator_id: int
    stream_id: int
    epoch_id: int
    seq: int

    def __post_init__(self) -> None:
        Identity(self.run_token, self.generator_id, self.stream_id, self.epoch_id, self.seq).pack()

    @classmethod
    def from_identity(cls, identity: Identity) -> "TrapKey":
        """Construct a key from a validated wire identity."""
        identity.pack()
        return cls(identity.run_token, identity.generator_id, identity.stream_id,
                   identity.epoch_id, identity.seq)


def _freeze_destinations(destinations: tuple[str, ...]) -> tuple[str, ...]:
    if isinstance(destinations, (str, bytes)):
        raise ValueError("destinations must be a sequence of destination identifiers")
    destinations = tuple(destinations)
    if any(not isinstance(destination, str) or not destination for destination in destinations):
        raise ValueError("destination identifiers must be non-empty strings")
    if len(set(destinations)) != len(destinations):
        raise ValueError("duplicate configured destinations cannot be represented as obligations")
    return destinations


@dataclass(frozen=True)
class RoutingConfig:
    """Explicit synthetic routing inputs, not a canonical TrapNinja config parser."""

    destinations: tuple[str, ...]
    blocked_destinations: tuple[str, ...] = ()
    blocked_ips: frozenset[str] = frozenset()
    blocked_oids: frozenset[str] = frozenset()
    redirected_ips: Mapping[str, str] = field(default_factory=dict)
    redirected_ranges: tuple[tuple[str, str], ...] = ()
    redirected_oids: Mapping[str, str] = field(default_factory=dict)
    redirected_destinations: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        destinations = _freeze_destinations(self.destinations)
        blocked_destinations = _freeze_destinations(self.blocked_destinations)
        redirected = {name: _freeze_destinations(group)
                      for name, group in self.redirected_destinations.items()}
        object.__setattr__(self, "destinations", destinations)
        object.__setattr__(self, "blocked_destinations", blocked_destinations)
        object.__setattr__(self, "blocked_ips", frozenset(self.blocked_ips))
        object.__setattr__(self, "blocked_oids", frozenset(self.blocked_oids))
        object.__setattr__(self, "redirected_ranges",
                           tuple((network, name) for network, name in self.redirected_ranges))
        object.__setattr__(self, "redirected_ips", MappingProxyType(dict(self.redirected_ips)))
        object.__setattr__(self, "redirected_oids", MappingProxyType(dict(self.redirected_oids)))
        object.__setattr__(self, "redirected_destinations", MappingProxyType(redirected))
        for network in self.blocked_ips:
            ip_network(network, strict=False)
        for network, _ in self.redirected_ranges:
            ip_network(network, strict=False)

    def route(self, source: str, oid: str) -> tuple[tuple[str, ...], str]:
        """Resolve the current v2c routing precedence for synthetic inputs."""
        address = ip_address(source)
        if any(address in ip_network(entry, strict=False) for entry in self.blocked_ips):
            return (), "filtered"
        if oid in self.blocked_oids:
            return self.blocked_destinations, "filtered"
        tag = self.redirected_ips.get(source, "")
        if not tag:
            tag = next((name for network, name in self.redirected_ranges
                        if address in ip_network(network, strict=False)), "")
        if tag and tag in self.redirected_destinations:
            return self.redirected_destinations[tag], "redirected"
        tag = self.redirected_oids.get(oid, "")
        if tag and tag in self.redirected_destinations:
            return self.redirected_destinations[tag], "redirected"
        return self.destinations, "normal"


@dataclass(frozen=True)
class Obligation:
    """A distinct trap and destination for which delivery is expected."""

    trap: TrapKey
    destination: str

    def __post_init__(self) -> None:
        if not isinstance(self.destination, str) or not self.destination:
            raise ValueError("destination must be a non-empty string")


@dataclass(frozen=True)
class ObligationPlan:
    """Ledger-backed expected and suppressed deliveries for one epoch."""

    offered_traps: frozenset[TrapKey]
    expected: frozenset[Obligation]
    not_expected_filtered: frozenset[Obligation]
    not_expected_redirected_away: frozenset[Obligation]


def build_obligations(
    traps: Mapping[TrapKey, tuple[str, str]],
    config: RoutingConfig,
    *,
    scope: EpochScope,
    ledgers: Mapping[tuple[int, int, int], SuccessfulSequenceLedger],
) -> ObligationPlan:
    """Classify deliveries only after all accepted ledger entries are accounted for."""
    snapshot_epoch_ledgers(scope, ledgers)
    seen: dict[tuple[int, int, int], int] = {}
    obligations: set[Obligation] = set()
    filtered: set[Obligation] = set()
    redirected: set[Obligation] = set()
    for trap, (source, oid) in traps.items():
        ledger_key = (trap.generator_id, trap.stream_id, trap.epoch_id)
        ledger = ledgers.get(ledger_key)
        if (trap.run_token != scope.run_token or trap.epoch_id != scope.epoch_id or ledger is None
                or ledger.stream_id != trap.stream_id or ledger.epoch_id != trap.epoch_id
                or not ledger.contains_accepted(trap.seq)):
            raise ValueError("trap identity is not present in the accepted ledger")
        seen[ledger_key] = seen.get(ledger_key, 0) + 1
        destinations, disposition = config.route(source, oid)
        obligations.update(Obligation(trap, destination) for destination in destinations)
        omitted = (Obligation(trap, destination) for destination in config.destinations
                   if destination not in destinations)
        if disposition == "filtered":
            filtered.update(omitted)
        elif disposition == "redirected":
            redirected.update(omitted)
    for (generator_id, stream_id, epoch_id), ledger in ledgers.items():
        if seen.get((generator_id, stream_id, epoch_id), 0) != ledger.accepted_count():
            raise ValueError("ledger does not match the complete set of accepted traps")
    return ObligationPlan(frozenset(traps), frozenset(obligations),
                          frozenset(filtered), frozenset(redirected))
