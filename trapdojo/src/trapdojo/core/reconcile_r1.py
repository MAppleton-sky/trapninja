"""Reconcile standalone generator and sink evidence for a direct rig check."""

import json
import math
from pathlib import Path
from typing import Any

from trapdojo.core.evidence import ledger_from_record
from trapdojo.core.manifest import RunConfig, manifest_digest, probe_epoch
from trapdojo.core.pcap import validate_pcap
from trapdojo.core.wire import EpochScope
from trapdojo.sink.gap_tracker import GapTracker


def _read(path: Path, *, jsonl: bool) -> Any:
    with path.open("rb") as source:
        raw = source.read(134_217_729)
    if len(raw) > 134_217_728:
        raise ValueError(f"{path}: evidence exceeds 128 MiB")
    try:
        if jsonl:
            return [json.loads(line) for line in raw.splitlines() if line.strip()]
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: incomplete or invalid evidence") from exc


def reconcile_direct(
    manifest: dict[str, Any], config: RunConfig, generator_path: Path, sink_path: Path, *,
    probe: bool = False,
    generator_pcap: Path | None = None, sink_pcap: Path | None = None,
    observations_only: bool = False,
) -> dict[str, Any]:
    """Compare exact accepted sequences with observations, without a SUT verdict."""
    if not probe and config.kind != "selfcheck" and not observations_only:
        raise ValueError("direct reconciliation is only valid for a direct-to-sink selfcheck")
    if observations_only and (probe or generator_pcap is not None or sink_pcap is not None):
        raise ValueError("observation summaries do not accept probe or pcap inputs")
    if (generator_pcap is None) != (sink_pcap is None):
        raise ValueError("supply both generator and sink pcaps")
    if probe and generator_pcap is not None:
        raise ValueError("pcap qualification is only available for the full selfcheck run")
    epochs = (probe_epoch(config),) if probe else config.epochs
    workers = 1 if probe else config.workers
    records = _read(generator_path, jsonl=True)
    sink = _read(sink_path, jsonl=False)
    if (not isinstance(records, list) or len(records) < 2
            or any(not isinstance(item, dict) for item in records) or not isinstance(sink, dict)):
        raise ValueError("invalid run evidence format")
    header, end = records[0], records[-1]
    for evidence in (header, sink):
        if any(evidence.get(key) != manifest[key] for key in
               ("run_id", "run_token_hex", "scenario_sha256", "inventory_sha256")):
            raise ValueError("evidence belongs to a different manifest")
        if evidence.get("manifest_sha256") != manifest_digest(manifest):
            raise ValueError("evidence does not match the complete manifest")
    if (header.get("type") != "header" or header.get("schema") != 1
            or sink.get("type") != "sink" or sink.get("schema") != 1):
        raise ValueError("unsupported evidence schema")
    phase = "probe" if probe else "run"
    if (header.get("phase") != phase or sink.get("phase") != phase
            or header.get("source_mode") != config.source_mode
            or header.get("source_count") != (len(config.source_ips) if config.source_mode == "spoof" else 1)):
        raise ValueError("evidence phase or source mode does not match the scenario")
    reasons = []
    if end != {"type": "end", "status": "COMPLETED"} or sink.get("status") != "COMPLETED":
        reasons.append("run did not complete")
    if sink.get("evidence_validity") != "VALID":
        reasons.append("sink marked its evidence invalid")
    if (type(sink.get("socket_drops")) is not int or sink["socket_drops"] != 0
            or sink.get("drop_evidence_error") is not None):
        reasons.append("sink drop evidence is missing or reports drops")
    rejected = sink.get("rejected")
    if (not isinstance(rejected, dict) or any(type(value) is not int or value < 0
                                               for value in rejected.values())):
        raise ValueError("invalid sink rejection counters")
    if any(rejected.values()):
        reasons.append("sink rejected datagrams")
    observed = sink.get("trackers")
    if not isinstance(observed, list) or any(not isinstance(item, dict) for item in observed):
        raise ValueError("invalid sink tracker evidence")
    observations: dict[tuple[int, int, int], dict[str, Any]] = {}
    for item in observed:
        key = item.get("generator_id"), item.get("stream_id"), item.get("epoch_id")
        if any(type(value) is not int for value in key):
            raise ValueError("invalid sink tracker identity")
        if key in observations:
            raise ValueError("duplicate sink tracker evidence")
        observations[key] = item
    expected_keys = {(1, stream, epoch.epoch_id)
                     for epoch in epochs for stream in range(workers)}
    if set(observations) - expected_keys:
        raise ValueError("sink contains an undeclared stream or epoch")
    send_records = records[1:-1]
    sent: dict[tuple[int, int, int], dict[str, Any]] = {}
    for item in send_records:
        key = item.get("generator_id"), item.get("stream_id"), item.get("epoch_id")
        if any(type(value) is not int for value in key):
            raise ValueError("invalid generator ledger identity")
        if key not in expected_keys or key in sent:
            raise ValueError("undeclared or duplicate generator ledger")
        sent[key] = item
    if set(sent) != expected_keys:
        reasons.append("generator ledgers are incomplete")
    epoch_summaries = []
    ledgers = {}
    token = bytes.fromhex(manifest["run_token_hex"])
    for epoch in epochs:
        for stream in range(workers):
            key = 1, stream, epoch.epoch_id
            if key not in sent:
                continue
            item = sent[key]
            scope = EpochScope(token, epoch.epoch_id)
            ledger = ledger_from_record(item, scope, generator_id=1, stream_id=stream)
            ledgers[key] = ledger
            if item.get("status") != "COMPLETED":
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} aborted")
            base, remainder = divmod(epoch.rate_tps, workers)
            requested = base + int(stream < remainder)
            elapsed = item.get("elapsed_ns")
            achieved = item.get("achieved_offered_rate_tps")
            if (item.get("requested_rate_tps") != requested or type(elapsed) is not int
                    or elapsed <= 0 or type(achieved) not in (int, float)
                    or not math.isfinite(achieved)
                    or not math.isclose(achieved, ledger.accepted_count() * 1e9 / elapsed,
                                        rel_tol=1e-12)):
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} lacks valid rate evidence")
            elif achieved < requested * 0.99:
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} underachieved its rate")
            if (type(elapsed) is not int or elapsed < epoch.duration_s * 1_000_000_000
                    or ledger.accepted_count() * 100 < requested * epoch.duration_s * 99):
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} did not complete its offered load")
            if item.get("source_port") != manifest["source_ports"][stream]:
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} has invalid source-port evidence")
            if not probe and item.get("p99_within_1ms") is not True:
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} exceeded the pacing p99 budget")
            ranges = sorted([(low, high) for low, high in ledger.accepted_ranges]
                            + [(low, high) for low, high, _ in ledger.abandoned])
            next_seq = 1
            for low, high in ranges:
                if low != next_seq:
                    raise ValueError("generator ledger has unaccounted sequence gaps")
                next_seq = high + 1
            if next_seq - 1 > requested * epoch.duration_s:
                raise ValueError("generator ledger exceeds the epoch's scheduled packet bound")
            if ledger.abandoned:
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} abandoned sends")
            if probe and config.source_mode == "spoof" and ledger.accepted_count() < len(config.source_ips):
                reasons.append("probe did not send at least one packet from every approved source")
            tracker = (GapTracker.from_snapshot(observations[key], scope, generator_id=1, stream_id=stream)
                       if key in observations else GapTracker(1, stream, scope))
            summary = tracker.reconcile(ledger, generator_id=1)
            excess_missing = (summary["missing_sequences"] * 100 > ledger.accepted_count() * 5
                              if probe else summary["missing_sequences"] != 0)
            if (not observations_only and
                    (excess_missing or summary["duplicate_datagrams"] or summary["unexpected_datagrams"])):
                reasons.append(f"worker {stream} epoch {epoch.epoch_id} has delivery discrepancies")
            epoch_summaries.append({
                "stream_id": stream, "epoch_id": epoch.epoch_id,
                "status": item.get("status"), "requested_rate_tps": requested,
                "achieved_offered_rate_tps": achieved,
                "p99_within_1ms": item.get("p99_within_1ms"),
                "accepted": ledger.accepted_count(),
                "abandoned": sum(high - low + 1 for low, high, _ in ledger.abandoned),
                **summary,
            })
    captures = None
    if generator_pcap is not None and sink_pcap is not None:
        if set(ledgers) != expected_keys:
            raise ValueError("all generator ledgers are required before pcap validation")
        captures = {
            "generator": validate_pcap(generator_pcap, token, config, ledgers, manifest["source_ports"]),
            "sink": validate_pcap(sink_pcap, token, config, ledgers, manifest["source_ports"]),
        }
    if observations_only:
        for item in epoch_summaries:
            item["accepted_sequences_not_seen_at_sink"] = item.pop("missing_sequences")
            item["accepted_ranges_not_seen_at_sink"] = item.pop("missing_ranges")
            item["accepted_sequences_seen_at_sink"] = item.pop("unique_delivery_obligations_satisfied")
        return {
            "kind": "run_observations", "run_id": manifest["run_id"],
            "evidence_status": "INVALID" if reasons else "VALID",
            "reasons": reasons, "streams": epoch_summaries,
            "socket_drops": sink.get("socket_drops"), "rejected": rejected,
            "drop_evidence_error": sink.get("drop_evidence_error"),
            "qualification": "NOT_QUALIFIED",
            "limitation": (
                "Observed sequences do not establish expected routing, filtering, "
                "TrapNinja loss attribution or a SUT verdict."
            ),
        }
    return {
        "kind": "source_probe" if probe else "direct_rig_evidence", "run_id": manifest["run_id"],
        "verdict": "INVALID" if reasons else "PASS",
        "verdict_scope": "rig", "reasons": reasons, "streams": epoch_summaries,
        "qualification": "NOT_QUALIFIED",
        "qualification_reason": (
            "Pcap validation alone does not establish a qualified ceiling or runtime parity"
            if captures is not None else "Two-host pcap and qualified-ceiling evidence have not been verified"
        ),
        "pcap_validation": captures,
    }
