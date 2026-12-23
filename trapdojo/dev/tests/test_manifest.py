"""Verify R1 run preparation and fail-closed lab targeting."""

import json
from ipaddress import IPv4Address
import os
from pathlib import Path
import select
import socket
import subprocess
import struct
import sys

import pytest

from trapdojo.core.manifest import load_config, load_manifest, manifest_digest, prepare_manifest, probe_epoch
from trapdojo.core.reconcile_r1 import reconcile_direct
from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.pcap import validate_pcap
from trapdojo.core.template import _oid, build_template
from trapdojo.core.wire import EpochScope, Identity
from trapdojo.generator.raw_packet import build_ipv4_udp
from trapdojo.generator.runtime import run_generator
from trapdojo.generator.worker import SendResult


@pytest.fixture
def inputs(tmp_path):
    scenario = {
        "kind": "selfcheck",
        "hosts": {"generator": ["gen"], "sink": "sink"},
        "safety": {"lab_allowlist": ["lab"], "safe_rate_ceiling_tps": 1000},
        "acknowledgements": {"spoofing_enabled": False},
        "generator": {
            "target_ip": "127.0.0.1", "target_port": 30001, "worker_count": 1,
            "profile": {"type": "constant", "rate_tps": 100, "duration_s": 1,
                        "settlement_timeout_s": 1},
            "sources": {"requested_mode": "udp", "allow_source_mode_fallback": False},
            "community": "test-community", "trap_oid": "1.3.6.1.6.3.1.1.5.3",
            "mtu_bytes": 1500, "abandon_after_retries": 3,
        },
        "sink": {"listeners": [{"bind_ip": "127.0.0.1", "bind_port": 30001,
                                "rcvbuf_bytes": 65536}]},
    }
    inventory = {"inventory": {"hosts": {
        "gen": {"address_ip": "127.0.0.1", "tags": ["lab"]},
        "sink": {"address_ip": "127.0.0.1", "tags": ["lab"]},
        "sut": {"address_ip": "192.0.2.1", "trap_port": 162, "tags": ["lab"]},
    }, "labs": {"lab": {"source_ips": ["192.0.2.10", "192.0.2.11"]}}}}
    scenario_path, inventory_path = tmp_path / "scenario.json", tmp_path / "inventory.json"

    def write():
        scenario_path.write_text(json.dumps(scenario), encoding="utf-8")
        inventory_path.write_text(json.dumps(inventory), encoding="utf-8")

    write()
    return scenario, inventory, scenario_path, inventory_path, write


def test_manifest_binds_random_run_identity_to_exact_input_files(inputs, tmp_path):
    scenario, _, spath, ipath, write = inputs
    first = prepare_manifest(spath, ipath, "test-1")
    second = prepare_manifest(spath, ipath, "test-1")
    assert first["run_token_hex"] != second["run_token_hex"]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(first), encoding="utf-8")
    manifest, config = load_manifest(path, spath, ipath)
    assert manifest["run_id"] == "test-1"
    assert config.epochs[0].rate_tps == 100
    scenario["generator"]["target_port"] = 30002
    scenario["sink"]["listeners"][0]["bind_port"] = 30002
    write()
    with pytest.raises(ValueError, match="manifest does not match"):
        load_manifest(path, spath, ipath)


def test_lab_and_target_must_match_inventory(inputs):
    scenario, inventory, spath, ipath, write = inputs
    scenario["generator"]["target_ip"] = "192.0.2.3"
    write()
    with pytest.raises(ValueError, match="declared sink"):
        load_config(spath, ipath)
    scenario["generator"]["target_ip"] = "127.0.0.1"
    inventory["inventory"]["hosts"]["sink"]["tags"] = ["other-lab"]
    write()
    with pytest.raises(ValueError, match="same approved lab"):
        load_config(spath, ipath)


def test_spoofing_requires_ack_and_individual_approved_ips(inputs):
    scenario, _, spath, ipath, write = inputs
    scenario["generator"]["sources"] = {"requested_mode": "spoof", "pool_ips": ["192.0.2.10"]}
    write()
    with pytest.raises(ValueError, match="spoofing requires"):
        load_config(spath, ipath)
    scenario["acknowledgements"]["spoofing_enabled"] = True
    write()
    config, _, _ = load_config(spath, ipath)
    assert config.source_ips == ("192.0.2.10",)
    scenario["generator"]["sources"]["pool_ips"] = ["192.0.2.0/24"]
    write()
    with pytest.raises(ValueError, match="approved lab"):
        load_config(spath, ipath)


def test_spoofed_run_cannot_start_without_same_run_probe_evidence(inputs, tmp_path):
    scenario, _, spath, ipath, write = inputs
    scenario["generator"]["sources"] = {"requested_mode": "spoof", "pool_ips": ["192.0.2.10"]}
    scenario["acknowledgements"]["spoofing_enabled"] = True
    write()
    config, _, _ = load_config(spath, ipath)
    manifest = prepare_manifest(spath, ipath, "probe-required")
    output = tmp_path / "must-not-exist"
    with pytest.raises(ValueError, match="requires matching"):
        run_generator(manifest, config, output)
    assert not output.exists()


def test_probe_checks_exact_95_percent_and_binds_the_complete_manifest(inputs, tmp_path):
    scenario, _, spath, ipath, write = inputs
    scenario["generator"]["sources"] = {"requested_mode": "spoof", "pool_ips": ["192.0.2.10"]}
    scenario["acknowledgements"]["spoofing_enabled"] = True
    write()
    config, _, _ = load_config(spath, ipath)
    manifest = prepare_manifest(spath, ipath, "probe-threshold")
    common = {key: manifest[key] for key in ("run_id", "run_token_hex", "scenario_sha256",
                                              "inventory_sha256")}
    common["manifest_sha256"] = manifest_digest(manifest)
    header = {"type": "header", "schema": 1, **common, "phase": "probe",
              "source_mode": "spoof", "source_count": 1}
    ledger = {"type": "ledger", "run_token_hex": manifest["run_token_hex"],
              "generator_id": 1, "stream_id": 0, "epoch_id": 0, "status": "COMPLETED",
              "accepted_ranges": [[1, 100]], "abandoned_ranges": [], "requested_rate_tps": 100,
              "elapsed_ns": 1_000_000_000, "achieved_offered_rate_tps": 100,
              "source_port": manifest["source_ports"][0]}
    sent = tmp_path / "probe-generator"
    sent.write_text("\n".join(map(json.dumps, [header, ledger, {"type": "end", "status": "COMPLETED"}])))
    tracker = {"run_token_hex": manifest["run_token_hex"], "generator_id": 1, "stream_id": 0,
               "epoch_id": 0, "received_ranges": [[1, 95]], "repeats": [], "datagrams_received": 95}
    sink = {"type": "sink", "schema": 1, **common, "phase": "probe", "status": "COMPLETED",
            "evidence_validity": "VALID", "socket_drops": 0, "drop_evidence_error": None,
            "rejected": {}, "trackers": [tracker]}
    received = tmp_path / "probe-sink"
    received.write_text(json.dumps(sink))
    assert reconcile_direct(manifest, config, sent, received, probe=True)["verdict"] == "PASS"
    tracker["received_ranges"] = [[1, 94]]
    tracker["datagrams_received"] = 94
    received.write_text(json.dumps(sink))
    assert reconcile_direct(manifest, config, sent, received, probe=True)["verdict"] == "INVALID"
    manifest["source_ports"][0] += 1
    with pytest.raises(ValueError, match="complete manifest"):
        reconcile_direct(manifest, config, sent, received, probe=True)


def test_probe_spans_every_approved_source(inputs):
    scenario, inventory, spath, ipath, write = inputs
    addresses = [f"192.0.2.{index}" for index in range(1, 102)]
    scenario["generator"]["sources"] = {"requested_mode": "spoof", "pool_ips": addresses}
    scenario["acknowledgements"]["spoofing_enabled"] = True
    inventory["inventory"]["labs"]["lab"]["source_ips"] = addresses
    write()
    config, _, _ = load_config(spath, ipath)
    assert probe_epoch(config).duration_s == 2


def test_sut_observations_distinguish_missing_from_duplicate_packets(inputs, tmp_path):
    """Equal totals do not conceal an unobserved sequence and duplicate."""
    scenario, _, spath, ipath, write = inputs
    scenario["kind"] = "sut"
    scenario["hosts"]["sut_primary"] = "sut"
    scenario["generator"]["target_ip"] = "192.0.2.1"
    scenario["generator"]["target_port"] = 162
    scenario["sink"]["qualified_ceiling_tps"] = 100
    write()
    config, _, _ = load_config(spath, ipath)
    manifest = prepare_manifest(spath, ipath, "observations")
    common = {key: manifest[key] for key in ("run_id", "run_token_hex", "scenario_sha256",
                                              "inventory_sha256")}
    common["manifest_sha256"] = manifest_digest(manifest)
    header = {"type": "header", "schema": 1, **common, "phase": "run",
              "source_mode": "udp", "source_count": 1}
    ledger = {"type": "ledger", "run_token_hex": manifest["run_token_hex"],
              "generator_id": 1, "stream_id": 0, "epoch_id": 1, "status": "COMPLETED",
              "accepted_ranges": [[1, 100]], "abandoned_ranges": [], "requested_rate_tps": 100,
              "elapsed_ns": 1_000_000_000, "achieved_offered_rate_tps": 100,
              "p99_within_1ms": True, "source_port": manifest["source_ports"][0]}
    sent = tmp_path / "generator.jsonl"
    sent.write_text("\n".join(map(json.dumps, [header, ledger, {"type": "end", "status": "COMPLETED"}])))
    tracker = {"run_token_hex": manifest["run_token_hex"], "generator_id": 1, "stream_id": 0,
               "epoch_id": 1, "received_ranges": [[1, 99]], "repeats": [[1, 1]],
               "datagrams_received": 100}
    sink = {"type": "sink", "schema": 1, **common, "phase": "run", "status": "COMPLETED",
            "evidence_validity": "VALID", "socket_drops": 0, "drop_evidence_error": None,
            "rejected": {}, "trackers": [tracker]}
    received = tmp_path / "sink.json"
    received.write_text(json.dumps(sink))
    report = reconcile_direct(manifest, config, sent, received, observations_only=True)
    assert report["evidence_status"] == "VALID"
    assert "verdict" not in report and report["qualification"] == "NOT_QUALIFIED"
    assert report["streams"][0]["accepted_sequences_not_seen_at_sink"] == 1
    assert report["streams"][0]["duplicate_datagrams"] == 1
    sink["socket_drops"] = 1
    received.write_text(json.dumps(sink))
    assert reconcile_direct(manifest, config, sent, received, observations_only=True)["evidence_status"] == "INVALID"
    sink["manifest_sha256"] = "invalid"
    received.write_text(json.dumps(sink))
    with pytest.raises(ValueError, match="complete manifest"):
        reconcile_direct(manifest, config, sent, received, observations_only=True)


def test_local_workflow_never_starts_main_run_after_failed_probe(inputs, tmp_path, monkeypatch):
    """A failed spoof probe prevents all full-rate traffic."""
    from trapdojo import workflow

    scenario, _, spath, ipath, write = inputs
    scenario["generator"]["sources"] = {"requested_mode": "spoof", "pool_ips": ["192.0.2.10"]}
    scenario["acknowledgements"]["spoofing_enabled"] = True
    write()
    phases = []

    def phase(_common, _config, directory, *, probe):
        phases.append(probe)
        return directory / "sent", directory / "received"

    monkeypatch.setattr(workflow, "_phase", phase)
    monkeypatch.setattr(workflow, "reconcile_direct",
                        lambda *args, **kwargs: {"verdict": "INVALID", "reasons": ["probe loss"]})
    with pytest.raises(ValueError, match="source probe failed"):
        workflow.run_local(spath, ipath, "failed-probe", tmp_path / "run")
    assert phases == [True]


def test_local_workflow_rejects_separate_hosts_without_starting_traffic(inputs, tmp_path, monkeypatch):
    """The local workflow cannot accidentally run a remote sink locally."""
    from trapdojo import workflow

    scenario, inventory, spath, ipath, write = inputs
    inventory["inventory"]["hosts"]["sink"]["address_ip"] = "127.0.0.2"
    scenario["generator"]["target_ip"] = "127.0.0.2"
    scenario["sink"]["listeners"][0]["bind_ip"] = "127.0.0.2"
    write()
    monkeypatch.setattr(workflow, "_phase", lambda *args, **kwargs: pytest.fail("traffic started"))
    with pytest.raises(ValueError, match="identical generator and sink"):
        workflow.run_local(spath, ipath, "remote", tmp_path / "run")


def test_local_workflow_requires_explicit_traffic_confirmation(inputs, tmp_path):
    """The CLI does not create evidence or send traffic without confirmation."""
    _, _, spath, ipath, _ = inputs
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"))
    output = tmp_path / "run"
    result = subprocess.run(
        [sys.executable, "-m", "trapdojo", "run", "--scenario", str(spath),
         "--inventory", str(ipath), "--run-id", "unconfirmed", "--output-dir", str(output)],
        env=env, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 2 and "--confirm" in result.stderr
    assert not output.exists()


def test_pcap_validator_checks_wire_checksums_and_exact_ledgers(inputs, tmp_path):
    _, _, spath, ipath, _ = inputs
    config, _, _ = load_config(spath, ipath)
    token = bytes(range(16))
    scope = EpochScope(token, 1)
    template = build_template(
        config.community, config.trap_oid, Identity(token, 1, 0, 1, 1), 0,
        (("1.3.6.1.4.1.5850.1.1", b"one"), ("1.3.6.1.4.1.5850.1.2", b"two"),
         ("1.3.6.1.4.1.5850.1.3", b"three")),
    )
    packets = [
        build_ipv4_udp(IPv4Address("127.0.0.1"), IPv4Address("127.0.0.1"), 32000,
                       config.target_port, template.patch(Identity(token, 1, 0, 1, sequence)),
                       identification=sequence, mtu=1500)
        for sequence in (1, 2)
    ]
    ledger = SuccessfulSequenceLedger(0, scope)
    ledger.record_accepted(1, 2)
    ledger.finalize()

    def save(frames):
        data = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
        for frame in frames:
            data += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        path.write_bytes(data)

    path = tmp_path / "capture.pcap"
    save(packets)
    report = validate_pcap(path, token, config, {(1, 0, 1): ledger}, [32000])
    assert report["validated_datagrams"] == 2
    save([packets[0]])
    with pytest.raises(ValueError, match="does not match generator ledger"):
        validate_pcap(path, token, config, {(1, 0, 1): ledger}, [32000])
    bad = bytearray(packets[1])
    bad[-1] ^= 1
    save([packets[0], bytes(bad)])
    with pytest.raises(ValueError, match="UDP checksum"):
        validate_pcap(path, token, config, {(1, 0, 1): ledger}, [32000])


def test_sut_target_and_rate_ceiling_are_enforced(inputs):
    scenario, _, spath, ipath, write = inputs
    scenario["kind"] = "sut"
    scenario["hosts"]["sut_primary"] = "sut"
    scenario["generator"]["target_ip"] = "192.0.2.1"
    scenario["generator"]["target_port"] = 162
    scenario["sink"]["qualified_ceiling_tps"] = 90
    write()
    with pytest.raises(ValueError, match="sink ceiling"):
        load_config(spath, ipath)
    scenario["sink"]["qualified_ceiling_tps"] = 200
    scenario["safety"]["safe_rate_ceiling_tps"] = 99
    write()
    with pytest.raises(ValueError, match="exact maximum"):
        load_config(spath, ipath)
    scenario["acknowledgements"]["rate_above_safe_ceiling_tps"] = 100
    write()
    load_config(spath, ipath)


def test_ramp_requires_acknowledgement_and_bounded_epoch_count(inputs):
    scenario, _, spath, ipath, write = inputs
    profile = scenario["generator"]["profile"]
    profile.update(type="ramp", start_rate_tps=100, end_rate_tps=300, step_tps=100, dwell_s=1)
    write()
    with pytest.raises(ValueError, match="ramp requires"):
        load_config(spath, ipath)
    scenario["acknowledgements"]["ramp_to_failure"] = True
    write()
    config, _, _ = load_config(spath, ipath)
    assert [epoch.rate_tps for epoch in config.epochs] == [100, 200, 300]
    profile.update(start_rate_tps=1, end_rate_tps=1_000_000_000, step_tps=1)
    write()
    with pytest.raises(ValueError, match="1000 epochs"):
        load_config(spath, ipath)


def test_weighted_oid_mix_is_bound_to_manifest_and_cannot_escape_scenario(inputs, tmp_path):
    scenario, _, spath, ipath, write = inputs
    scenario["generator"].pop("trap_oid")
    scenario["generator"]["oid_mix_ref"] = "mix.json"
    mix = tmp_path / "mix.json"
    mix.write_text(json.dumps({"oids": [{"oid": "1.3.6.1.6.3.1.1.5.3", "weight": 4},
                                        {"oid": "1.3.6.1.6.3.1.1.5.4", "weight": 1}]}))
    write()
    manifest = prepare_manifest(spath, ipath, "weighted")
    config, _, _ = load_config(spath, ipath)
    assert config.oid_mix == (("1.3.6.1.6.3.1.1.5.3", 4), ("1.3.6.1.6.3.1.1.5.4", 1))
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    mix.write_text(json.dumps({"oids": [{"oid": "1.3.6.1.6.3.1.1.5.3", "weight": 1}]}))
    with pytest.raises(ValueError, match="manifest does not match"):
        load_manifest(manifest_path, spath, ipath)
    scenario["generator"]["oid_mix_ref"] = "../outside.json"
    write()
    with pytest.raises(ValueError, match="within the scenario directory"):
        load_config(spath, ipath)


def test_worker_uses_weighted_oid_templates(inputs, tmp_path, monkeypatch):
    from trapdojo.generator import runtime

    scenario, _, spath, ipath, write = inputs
    scenario["generator"].pop("trap_oid")
    scenario["generator"]["oid_mix_ref"] = "mix.json"
    (tmp_path / "mix.json").write_text(json.dumps({
        "oids": [{"oid": "1.3.6.1.6.3.1.1.5.3", "weight": 4},
                 {"oid": "1.3.6.1.6.3.1.1.5.4", "weight": 1}],
    }))
    write()
    config, _, _ = load_config(spath, ipath)
    observed = []

    class Sender:
        backend = "test"

        def __init__(self, _config, _port):
            pass

        def send(self, packets):
            observed.extend(payload for _, payload in packets)
            return SendResult(len(packets))

        def close(self):
            pass

    monkeypatch.setattr(runtime, "ConnectedSender", Sender)
    result = runtime._worker(config, bytes(16), config.epochs[0], 0, 100, 32000, str(tmp_path))
    assert result["status"] == "COMPLETED"
    assert all(_oid("1.3.6.1.6.3.1.1.5.3") in packet for packet in observed[:4])
    assert _oid("1.3.6.1.6.3.1.1.5.4") in observed[4]


def test_standalone_roles_share_manifest_and_reconcile_loopback(inputs, tmp_path):
    scenario, _, spath, ipath, write = inputs
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    scenario["generator"]["target_port"] = port
    scenario["generator"]["worker_count"] = 2
    scenario["sink"]["listeners"][0]["bind_port"] = port
    write()
    manifest = tmp_path / "manifest.json"
    sent = tmp_path / "sent.jsonl"
    received = tmp_path / "received.json"
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"))
    command = [sys.executable, "-u", "-m", "trapdojo"]
    common = ["--scenario", str(spath), "--inventory", str(ipath)]
    subprocess.run(command + ["prepare", *common, "--run-id", "loopback", "--output", str(manifest)],
                   env=env, check=True, capture_output=True, text=True)
    shared = [*common, "--manifest", str(manifest)]
    sink = subprocess.Popen(
        command + ["sink", *shared, "--duration", "3", "--output", str(received)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert sink.stdout is not None
        ready, _, _ = select.select([sink.stdout], [], [], 5)
        assert ready, "sink did not become ready"
        assert json.loads(sink.stdout.readline())["status"] == "READY"
        result = subprocess.run(
            command + ["generate", *shared, "--output", str(sent)],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert result.returncode == 0, result.stderr
        _, error = sink.communicate(timeout=10)
        assert sink.returncode in (0, 1), error
    finally:
        if sink.poll() is None:
            sink.terminate()
            sink.communicate(timeout=5)
    result = subprocess.run(
        command + ["selfcheck", *shared, "--generator-evidence", str(sent),
                   "--sink-evidence", str(received)],
        env=env, capture_output=True, text=True, timeout=5,
    )
    report = json.loads(result.stdout)
    assert report["qualification"] == "NOT_QUALIFIED"
    assert len(report["streams"]) == 2
    assert all(stream["accepted"] > 0 and stream["missing_sequences"] == 0
               for stream in report["streams"])
    partial_dir = sent.with_name(sent.name + ".partials")
    for stream in range(2):
        snapshots = [json.loads(line) for line in
                     (partial_dir / f"stream-{stream}.jsonl").read_text().splitlines()]
        assert snapshots and snapshots[-1]["stream_id"] == stream
        assert snapshots[-1]["run_token_hex"] == json.loads(manifest.read_text())["run_token_hex"]
    if report["verdict"] == "INVALID":
        assert all("drop evidence" in reason or "sink marked" in reason or "pacing p99" in reason
                   or "underachieved" in reason or "offered load" in reason
                   for reason in report["reasons"])
