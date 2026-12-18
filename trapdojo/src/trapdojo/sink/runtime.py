"""Standalone single-listener R1 sink."""

from pathlib import Path
import socket
from typing import Any, Callable

from trapdojo.core.evidence import write_record
from trapdojo.core.manifest import RunConfig, manifest_digest, probe_epoch
from trapdojo.sink.extractor import ExpectedIdentity
from trapdojo.sink.listener import receive


def run_sink(
    manifest: dict[str, Any], config: RunConfig, output: Path, duration_s: float,
    ready: Callable[[], None], *, probe: bool = False,
) -> bool:
    """Receive one run and persist observations and local drop evidence."""
    token = bytes.fromhex(manifest["run_token_hex"])
    epochs = (probe_epoch(config),) if probe else config.epochs
    workers = 1 if probe else config.workers
    minimum_duration = sum(item.duration_s for item in epochs)
    if not probe:
        minimum_duration += config.settlement_s * (len(epochs) - 1) + config.cooldown_s
    if duration_s < minimum_duration:
        raise ValueError(f"sink duration must be at least {minimum_duration} seconds")
    max_sequence = max(epoch.rate_tps * epoch.duration_s for epoch in epochs) + 1024
    expected = ExpectedIdentity(
        token, frozenset((1, stream) for stream in range(workers)),
        frozenset(epoch.epoch_id for epoch in epochs), max_sequence,
    )
    with output.open("x", encoding="utf-8") as out:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, config.receive_buffer)
            sock.bind((config.sink_ip, config.sink_port))
            result = receive(sock, expected, duration_s=duration_s,
                             max_datagram_bytes=config.mtu - 28, ready=ready)
        evidence_valid = (result.socket_drops == 0 and result.drop_evidence_error is None
                          and not any(result.rejected.values()))
        write_record(out, {
            "schema": 1, "type": "sink", "status": "COMPLETED",
            "evidence_validity": "VALID" if evidence_valid else "INVALID",
            "run_id": manifest["run_id"], "run_token_hex": manifest["run_token_hex"],
            "scenario_sha256": manifest["scenario_sha256"],
            "inventory_sha256": manifest["inventory_sha256"],
            "manifest_sha256": manifest_digest(manifest),
            "receiver_backend": result.receiver_backend,
            "phase": "probe" if probe else "run",
            "receive_buffer_bytes": result.receive_buffer_bytes,
            "socket_drops": result.socket_drops, "drop_evidence_error": result.drop_evidence_error,
            "rejected": result.rejected,
            "trackers": [tracker.snapshot() for _, tracker in sorted(result.trackers.items())],
        })
        return evidence_valid
