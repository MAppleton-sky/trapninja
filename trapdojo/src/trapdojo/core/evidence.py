"""Persistence helpers for run-bound R1 evidence."""

import json
import os
from pathlib import Path
from typing import Any, TextIO

from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.wire import EpochScope


def write_record(out: TextIO, record: dict[str, Any]) -> None:
    """Durably append one JSONL record; write errors are not suppressed."""
    out.write(json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n")
    out.flush()
    os.fsync(out.fileno())


def write_json_exclusive(path: Path, record: dict[str, Any]) -> None:
    """Create new evidence without overwriting an earlier run."""
    with path.open("x", encoding="utf-8") as out:
        write_record(out, record)


def ledger_record(ledger: SuccessfulSequenceLedger, generator_id: int) -> dict[str, Any]:
    """Serialize a finalized ledger with explicit generator identity."""
    if not ledger.finalized:
        raise ValueError("only finalized ledgers may be persisted")
    return {
        "type": "ledger", "run_token_hex": ledger.scope.run_token.hex(),
        "generator_id": generator_id, "stream_id": ledger.stream_id,
        "epoch_id": ledger.epoch_id, "accepted_ranges": ledger.accepted_ranges,
        "abandoned_ranges": ledger.abandoned,
    }


def ledger_from_record(record: dict[str, Any], scope: EpochScope, *,
                       generator_id: int, stream_id: int) -> SuccessfulSequenceLedger:
    """Restore a ledger only if its run, epoch, stream and generator match."""
    if (not isinstance(record, dict) or record.get("type") != "ledger"
            or record.get("run_token_hex") != scope.run_token.hex()
            or record.get("generator_id") != generator_id or record.get("stream_id") != stream_id
            or record.get("epoch_id") != scope.epoch_id):
        raise ValueError("send ledger does not match the declared scope")
    accepted, abandoned = record.get("accepted_ranges"), record.get("abandoned_ranges")
    if not isinstance(accepted, list) or not isinstance(abandoned, list):
        raise ValueError("invalid ledger ranges")
    ledger = SuccessfulSequenceLedger(stream_id, scope)
    for item in accepted:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("invalid accepted range")
        ledger.record_accepted(item[0], item[1])
    for item in abandoned:
        if not isinstance(item, list) or len(item) != 3:
            raise ValueError("invalid abandoned range")
        ledger.record_abandoned(item[0], item[1], item[2])
    if list(map(list, ledger.accepted_ranges)) != accepted or list(map(list, ledger.abandoned)) != abandoned:
        raise ValueError("ledger ranges must be sorted, disjoint and normalized")
    ledger.finalize()
    return ledger
