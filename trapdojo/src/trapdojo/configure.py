"""Interactive creation of a bounded lab scenario and inventory."""

import getpass
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Callable
import warnings

from trapdojo.core.manifest import load_config


def _integer(ask: Callable[[str], str], prompt: str) -> int:
    try:
        return int(ask(prompt))
    except ValueError as exc:
        raise ValueError(f"{prompt.strip()}: enter an integer") from exc


def _secret() -> str:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("configuration requires an interactive terminal for hidden community input")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass("Lab SNMPv2c community (hidden): ")
    except getpass.GetPassWarning as exc:
        raise ValueError("cannot read the community without echo; use a secure terminal") from exc


def configure(
    scenario_path: Path, inventory_path: Path, *,
    ask: Callable[[str], str] = input, secret: Callable[[], str] = _secret,
) -> None:
    """Create new, validated SUT input files after explicit lab approval."""
    if scenario_path.resolve() == inventory_path.resolve():
        raise ValueError("scenario and inventory must be different files")
    if ask("Type APPROVED to confirm this is an authorised isolated lab: ") != "APPROVED":
        raise ValueError("lab approval was not confirmed")
    lab = ask("Lab tag: ").strip()
    generator_ip = ask("Generator host IPv4: ").strip()
    sink_ip = ask("Sink host IPv4: ").strip()
    target_ip = ask("TrapNinja host IPv4: ").strip()
    target_port = _integer(ask, "TrapNinja UDP port: ")
    sink_port = _integer(ask, "Sink UDP port: ")
    rate = _integer(ask, "Requested traps per second: ")
    duration = _integer(ask, "Duration in seconds: ")
    safe_ceiling = _integer(ask, "Approved lab rate ceiling (tps): ")
    sink_ceiling = _integer(ask, "Operator-declared sink ceiling (tps; not verified): ")
    mode = ask("Source mode (udp or spoof): ").strip()
    approved: list[str] = []
    requested: list[str] = []
    if mode == "spoof":
        approved = [item.strip() for item in ask("Independently approved source IPs (comma-separated): ").split(",")]
        requested = [item.strip() for item in ask("Requested source IPs (comma-separated): ").split(",")]
        if ask("Type APPROVED to confirm network permission to spoof these sources: ") != "APPROVED":
            raise ValueError("spoofing approval was not confirmed")
    community = secret()
    if not community or community == "REPLACE_WITH_LAB_COMMUNITY":
        raise ValueError("provide the actual approved lab community")
    sources: dict[str, object] = {"requested_mode": mode, "allow_source_mode_fallback": False}
    if mode == "spoof":
        sources["pool_ips"] = requested
    inventory = {"inventory": {"hosts": {
        "generator": {"address_ip": generator_ip, "tags": [lab]},
        "sink": {"address_ip": sink_ip, "tags": [lab]},
        "sut": {"address_ip": target_ip, "trap_port": target_port, "tags": [lab]},
    }, "labs": {lab: {"source_ips": approved}}}}
    scenario = {
        "kind": "sut", "name": "guided-lab-test",
        "hosts": {"generator": ["generator"], "sink": "sink", "sut_primary": "sut"},
        "safety": {"lab_allowlist": [lab], "safe_rate_ceiling_tps": safe_ceiling},
        "acknowledgements": {"spoofing_enabled": mode == "spoof", "ramp_to_failure": False,
                             "rate_above_safe_ceiling_tps": None},
        "generator": {
            "target_ip": target_ip, "target_port": target_port, "worker_count": 1,
            "profile": {"type": "constant", "rate_tps": rate, "duration_s": duration,
                        "settlement_timeout_s": 3},
            "sources": sources, "community": community, "trap_oid": "1.3.6.1.6.3.1.1.5.3",
            "mtu_bytes": 1500, "version_mix": {"v2c": 100}, "abandon_after_retries": 3,
        },
        "sink": {"listeners": [{"bind_ip": sink_ip, "bind_port": sink_port,
                                 "rcvbuf_bytes": 33554432}],
                 "qualified_ceiling_tps": sink_ceiling},
        "actions": [],
    }
    with tempfile.TemporaryDirectory(prefix="trapdojo-config-") as directory:
        root = Path(directory)
        candidate_scenario, candidate_inventory = root / "scenario.json", root / "inventory.json"
        candidate_scenario.write_text(json.dumps(scenario), encoding="utf-8")
        candidate_inventory.write_text(json.dumps(inventory), encoding="utf-8")
        load_config(candidate_scenario, candidate_inventory)
    created: list[Path] = []
    try:
        for path, data in ((inventory_path, inventory), (scenario_path, scenario)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(data, output, indent=2)
                output.write("\n")
    except OSError:
        for path in created:
            path.unlink()
        raise
