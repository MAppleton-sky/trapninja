"""Fail-closed R1 scenario validation and shared run manifests."""

from dataclasses import dataclass
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
from typing import Any

from trapdojo.core.template import build_template
from trapdojo.core.wire import Identity
from trapdojo.generator.sources import SourcePool


@dataclass(frozen=True)
class Epoch:
    """One bounded traffic phase."""

    epoch_id: int
    rate_tps: int
    duration_s: int
    phase: str = "measurement"


@dataclass(frozen=True)
class RunConfig:
    """Validated R1 settings common to generator and sink."""

    target_ip: str
    target_port: int
    sink_ip: str
    sink_port: int
    source_mode: str
    source_ips: tuple[str, ...]
    approved_source_ips: tuple[str, ...]
    epochs: tuple[Epoch, ...]
    settlement_s: int
    workers: int
    max_retries: int
    receive_buffer: int
    lab: str
    community: bytes
    trap_oid: str
    mtu: int
    kind: str
    cooldown_s: int
    generator_ip: str
    oid_mix: tuple[tuple[str, int], ...]
    oid_mix_sha256: str | None


def probe_epoch(config: RunConfig) -> Epoch:
    """Return a low-rate epoch for validating the actual spoofing path."""
    rate = min(100, min(epoch.rate_tps for epoch in config.epochs))
    count = max(100, len(config.source_ips)) if config.source_mode == "spoof" else 100
    return Epoch(0, rate, (count + rate - 1) // rate, "probe")


def manifest_digest(manifest: dict[str, Any]) -> str:
    """Hash the complete manifest so evidence also binds the port assignments."""
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{label} must be an object")
    return value


def _number(value: Any, label: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label} must be an integer in {low}..{high}")
    return value


def _string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _ip(value: Any, label: str) -> str:
    try:
        address = ipaddress.IPv4Address(_string(value, label))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"{label} must be a literal IPv4 address") from exc
    if address.is_unspecified or address.is_multicast or int(address) == 0xffffffff:
        raise ValueError(f"{label} must be a unicast IPv4 address")
    return str(address)


def _read_json(path: Path) -> tuple[dict[str, Any], str]:
    with path.open("rb") as source:
        raw = source.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ValueError(f"{path}: JSON file exceeds 1 MiB")

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{path}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        parsed = json.loads(raw, object_pairs_hook=unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: invalid JSON") from exc
    return _object(parsed, str(path)), hashlib.sha256(raw).hexdigest()


def load_config(scenario_path: Path, inventory_path: Path) -> tuple[RunConfig, str, str]:
    """Validate an R1 scenario against an independently supplied lab inventory."""
    scenario, scenario_hash = _read_json(scenario_path)
    inventory_doc, inventory_hash = _read_json(inventory_path)
    inventory = _object(inventory_doc.get("inventory"), "inventory")
    inventory_hosts = _object(inventory.get("hosts"), "inventory.hosts")
    labs = _object(inventory.get("labs"), "inventory.labs")
    hosts = _object(scenario.get("hosts"), "hosts")
    safety = _object(scenario.get("safety"), "safety")
    acknowledgements = _object(scenario.get("acknowledgements"), "acknowledgements")
    generator = _object(scenario.get("generator"), "generator")
    sink = _object(scenario.get("sink"), "sink")
    allowed_labs = safety.get("lab_allowlist")
    if (not isinstance(allowed_labs, list) or not allowed_labs
            or any(not isinstance(name, str) or not name for name in allowed_labs)):
        raise ValueError("safety.lab_allowlist must list approved lab names")
    generator_hosts = hosts.get("generator")
    if not isinstance(generator_hosts, list) or len(generator_hosts) != 1:
        raise ValueError("R1 requires exactly one generator host")
    gen_name = _string(generator_hosts[0], "hosts.generator")
    sink_name = _string(hosts.get("sink"), "hosts.sink")
    kind = scenario.get("kind")
    if kind not in ("selfcheck", "sut"):
        raise ValueError("kind must be 'selfcheck' or 'sut'")
    target_name = sink_name if kind == "selfcheck" else _string(hosts.get("sut_primary"), "hosts.sut_primary")
    selected_hosts = []
    for name in (gen_name, sink_name, target_name):
        host = _object(inventory_hosts.get(name), f"inventory host {name}")
        tags = host.get("tags")
        if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
            raise ValueError(f"inventory host {name} must have a list of tags")
        selected_hosts.append(host)
    common_labs = set(allowed_labs)
    for host in selected_hosts:
        common_labs.intersection_update(host["tags"])
    if not common_labs:
        raise ValueError("generator, sink and target must belong to the same approved lab")
    target_ip = _ip(generator.get("target_ip"), "generator.target_ip")
    target_port = _number(generator.get("target_port"), "generator.target_port", 1, 65535)
    listeners = sink.get("listeners")
    if not isinstance(listeners, list) or len(listeners) != 1:
        raise ValueError("R1 requires exactly one sink listener")
    listener = _object(listeners[0], "sink listener")
    sink_ip = _ip(listener.get("bind_ip"), "sink.bind_ip")
    sink_port = _number(listener.get("bind_port"), "sink.bind_port", 1, 65535)
    if sink_ip != _ip(selected_hosts[1].get("address_ip"), "inventory sink address"):
        raise ValueError("sink.bind_ip does not match the inventory sink address")
    target_host = selected_hosts[2]
    if kind == "selfcheck":
        if (target_ip, target_port) != (sink_ip, sink_port):
            raise ValueError("selfcheck target must be the declared sink address and port")
    else:
        addresses = {_ip(target_host.get("address_ip"), "inventory target address")}
        if target_host.get("trap_vip") is not None:
            addresses.add(_ip(target_host["trap_vip"], "inventory target VIP"))
        trap_port = _number(target_host.get("trap_port"), "inventory target trap_port", 1, 65535)
        if target_ip not in addresses or target_port != trap_port:
            raise ValueError("generator target does not match the inventory SUT address and port")
    sources = _object(generator.get("sources"), "generator.sources")
    mode = sources.get("requested_mode")
    if mode not in ("udp", "spoof"):
        raise ValueError("R1 source mode must be 'udp' or 'spoof'")
    if sources.get("allow_source_mode_fallback", False) is not False:
        raise ValueError("source-mode fallback is not implemented; set it to false")
    if mode == "udp" and sources.get("pool_ips"):
        raise ValueError("source IP pools require spoof mode")
    source_ips: tuple[str, ...] = ()
    approved: tuple[str, ...] = ()
    selected_lab = ""
    for lab in sorted(common_labs):
        lab_config = _object(labs.get(lab), f"inventory lab {lab}")
        if mode == "spoof":
            if acknowledgements.get("spoofing_enabled") is not True:
                raise ValueError("spoofing requires acknowledgements.spoofing_enabled=true")
            try:
                pool = SourcePool.from_lists(sources.get("pool_ips"), lab_config.get("source_ips"))
            except ValueError:
                continue
            source_ips = tuple(map(str, pool.addresses))
            approved = tuple(map(str, pool.approved))
        selected_lab = lab
        break
    if not selected_lab:
        raise ValueError("no common approved lab contains the requested source IP list")
    profile = _object(generator.get("profile"), "generator.profile")
    profile_type = profile.get("type")
    duration = _number(profile.get("duration_s") if profile_type == "constant" else
                       profile.get("dwell_s"), "profile duration", 1, 86400)
    if profile_type == "constant":
        rates = [_number(profile.get("rate_tps"), "profile.rate_tps", 1, 1_000_000_000)]
        warmup = 0
        cooldown = 0
    elif profile_type == "ramp":
        if acknowledgements.get("ramp_to_failure") is not True:
            raise ValueError("ramp requires acknowledgements.ramp_to_failure=true")
        start = _number(profile.get("start_rate_tps"), "start_rate_tps", 1, 1_000_000_000)
        end = _number(profile.get("end_rate_tps"), "end_rate_tps", start, 1_000_000_000)
        step = _number(profile.get("step_tps"), "step_tps", 1, 1_000_000_000)
        if (end - start) % step or (end - start) // step + 1 > 1000:
            raise ValueError("ramp must reach the end exactly in at most 1000 epochs")
        rates = list(range(start, end + 1, step))
        warmup = _number(profile.get("warmup_s", 0), "warmup_s", 0, 86400)
        cooldown = _number(profile.get("cooldown_s", 0), "cooldown_s", 0, 86400)
    else:
        raise ValueError("R1 supports only constant and ramp profiles")
    safe_ceiling = _number(safety.get("safe_rate_ceiling_tps"), "safe_rate_ceiling_tps", 1, 1_000_000_000)
    override = acknowledgements.get("rate_above_safe_ceiling_tps")
    if max(rates) > safe_ceiling and (type(override) is not int or override != max(rates)):
        raise ValueError("rate above safe ceiling requires acknowledgement of the exact maximum rate")
    if kind == "sut":
        sink_ceiling = _number(sink.get("qualified_ceiling_tps"), "sink.qualified_ceiling_tps", 1, 1_000_000_000)
        if max(rates) > sink_ceiling:
            raise ValueError("requested rate exceeds the declared sink ceiling")
    malformed = _object(generator.get("malformed", {}), "generator.malformed")
    if malformed.get("enabled", False) or malformed.get("classes", []):
        raise ValueError("malformed traffic is not implemented in R1")
    if scenario.get("actions", []):
        raise ValueError("disruptive actions are not implemented in R1")
    versions = generator.get("version_mix", {"v2c": 100})
    if (not isinstance(versions, dict) or any(type(value) is not int for value in versions.values())
            or versions not in ({"v2c": 100}, {"v1": 0, "v2c": 100, "v3": 0})):
        raise ValueError("R1 supports only a 100% v2c version mix")
    mix_hash = None
    if "oid_mix_ref" in generator:
        if "trap_oid" in generator:
            raise ValueError("specify either oid_mix_ref or trap_oid, not both")
        ref = Path(_string(generator["oid_mix_ref"], "generator.oid_mix_ref"))
        root = scenario_path.resolve().parent
        mix_path = (root / ref).resolve()
        if ref.is_absolute() or not mix_path.is_relative_to(root):
            raise ValueError("oid_mix_ref must stay within the scenario directory")
        mix, mix_hash = _read_json(mix_path)
        entries = mix.get("oids")
        if not isinstance(entries, list) or not 1 <= len(entries) <= 256:
            raise ValueError("OID mix must contain 1..256 weighted OIDs")
        oid_mix = tuple(
            (_string(_object(entry, "OID mix entry").get("oid"), "OID"),
             _number(_object(entry, "OID mix entry").get("weight"), "OID weight", 1, 1_000_000))
            for entry in entries
        )
        if len({oid for oid, _ in oid_mix}) != len(oid_mix) or sum(weight for _, weight in oid_mix) > 1_000_000:
            raise ValueError("OID mix must contain unique OIDs with total weight at most 1000000")
    else:
        oid_mix = ((_string(generator.get("trap_oid"), "generator.trap_oid"), 1),)
    try:
        community = _string(generator.get("community"), "generator.community").encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("generator.community must be valid UTF-8") from None
    if len(community) > 255:
        raise ValueError("generator.community must fit in 255 UTF-8 bytes")
    workers = _number(generator.get("worker_count"), "worker_count", 1, 128)
    if workers > min(rates):
        raise ValueError("worker_count cannot exceed the smallest requested rate")
    epochs = []
    if warmup:
        epochs.append(Epoch(1, rates[0], warmup, "warmup"))
    first_measurement_id = len(epochs) + 1
    epochs.extend(Epoch(first_measurement_id + index, rate, duration)
                  for index, rate in enumerate(rates))
    settlement = _number(profile.get("settlement_timeout_s"), "settlement_timeout_s", 1, 3600)
    if sum(epoch.duration_s for epoch in epochs) + settlement * (len(epochs) - 1) + cooldown > 86400:
        raise ValueError("run duration including settlement and cooldown cannot exceed one day")
    result = RunConfig(
        target_ip, target_port, sink_ip, sink_port, mode, source_ips, approved,
        tuple(epochs), settlement,
        workers,
        _number(generator.get("abandon_after_retries"), "abandon_after_retries", 0, 100),
        _number(listener.get("rcvbuf_bytes"), "rcvbuf_bytes", 4096, 1 << 30),
        selected_lab, community,
        oid_mix[0][0],
        _number(generator.get("mtu_bytes"), "generator.mtu_bytes", 68, 65535),
        kind, cooldown, _ip(selected_hosts[0].get("address_ip"), "inventory generator address"),
        oid_mix, mix_hash,
    )
    for oid, _ in result.oid_mix:
        template = build_template(
            result.community, oid, Identity(bytes(16), 1, 0, 1, 1), 0,
            (("1.3.6.1.4.1.5850.1.1", b"one"), ("1.3.6.1.4.1.5850.1.2", b"two"),
             ("1.3.6.1.4.1.5850.1.3", b"three")),
        )
        if template.approx_bytes + 28 > result.mtu:
            raise ValueError("SNMP template exceeds generator.mtu_bytes")
    if result.source_mode == "spoof" and probe_epoch(result).duration_s > 86400:
        raise ValueError("source probe would exceed one day at the configured safe rate")
    return result, scenario_hash, inventory_hash


def prepare_manifest(scenario_path: Path, inventory_path: Path, run_id: str) -> dict[str, Any]:
    """Validate inputs and create a fresh, run-specific manifest."""
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", run_id):
        raise ValueError("run_id must contain 1..64 safe ASCII letters, digits, dot, dash or underscore")
    config, scenario_hash, inventory_hash = load_config(scenario_path, inventory_path)
    return {
        "manifest_schema_version": 1, "run_id": run_id, "run_token_hex": secrets.token_hex(16),
        "scenario_sha256": scenario_hash, "inventory_sha256": inventory_hash,
        "oid_mix_sha256": config.oid_mix_sha256,
        "lab": config.lab, "generator_id": 1, "worker_count": config.workers,
        "source_ports": secrets.SystemRandom().sample(range(1024, 65536), config.workers),
        "epochs": [{"epoch_id": item.epoch_id, "rate_tps": item.rate_tps,
                    "duration_s": item.duration_s, "phase": item.phase} for item in config.epochs],
        "qualification": "NOT_QUALIFIED",
    }


def load_manifest(path: Path, scenario_path: Path, inventory_path: Path) -> tuple[dict[str, Any], RunConfig]:
    """Reject changed configuration and inconsistent run identity before opening sockets."""
    manifest, _ = _read_json(path)
    config, scenario_hash, inventory_hash = load_config(scenario_path, inventory_path)
    if (type(manifest.get("manifest_schema_version")) is not int
            or manifest["manifest_schema_version"] != 1 or manifest.get("qualification") != "NOT_QUALIFIED"):
        raise ValueError("unsupported manifest schema")
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", run_id):
        raise ValueError("invalid manifest run_id")
    token = manifest.get("run_token_hex")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
        raise ValueError("invalid manifest run token")
    expected_epochs = [{"epoch_id": item.epoch_id, "rate_tps": item.rate_tps,
                        "duration_s": item.duration_s, "phase": item.phase} for item in config.epochs]
    source_ports = manifest.get("source_ports")
    if (not isinstance(source_ports, list) or len(source_ports) != config.workers
            or any(type(port) is not int or not 1024 <= port <= 65535 for port in source_ports)
            or len(set(source_ports)) != len(source_ports)):
        raise ValueError("manifest must declare one distinct unprivileged source port per worker")
    if (manifest.get("scenario_sha256") != scenario_hash or manifest.get("inventory_sha256") != inventory_hash
            or manifest.get("lab") != config.lab or manifest.get("generator_id") != 1
            or manifest.get("oid_mix_sha256") != config.oid_mix_sha256
            or manifest.get("worker_count") != config.workers or manifest.get("epochs") != expected_epochs):
        raise ValueError("manifest does not match scenario or inventory; prepare a new run")
    return manifest, config
