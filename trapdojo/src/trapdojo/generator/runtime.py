"""Standalone R1 generator supervisor."""

from concurrent.futures import ProcessPoolExecutor
from bisect import bisect_right
from itertools import accumulate
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
import time
from typing import Any

from trapdojo.core.evidence import ledger_record, write_record
from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.manifest import Epoch, RunConfig, manifest_digest, probe_epoch
from trapdojo.core.reconcile_r1 import reconcile_direct
from trapdojo.core.template import build_template
from trapdojo.core.wire import EpochScope, Identity
from trapdojo.generator.sender import ConnectedSender
from trapdojo.generator.worker import WorkerError, run_epoch


class _PartialWriter:
    """Write periodic ledger snapshots off the packet-pacing thread."""

    def __init__(self, path: Path) -> None:
        self._queue: Queue[dict[str, object]] = Queue(maxsize=64)
        self._stop = Event()
        self._ready = Event()
        self._error: str | None = None
        self._path = path
        self._thread = Thread(target=self._write, name="trapdojo-ledger-writer")
        self._thread.start()
        self._ready.wait()
        self._check()

    def _write(self) -> None:
        try:
            with self._path.open("a", encoding="utf-8") as out:
                self._ready.set()
                while not self._stop.is_set() or not self._queue.empty():
                    try:
                        snapshot = self._queue.get(timeout=0.1)
                    except Empty:
                        continue
                    write_record(out, snapshot)
        except (OSError, TypeError, ValueError) as exc:
            self._error = f"periodic ledger write failed: {type(exc).__name__}: {exc}"
            self._ready.set()

    def _check(self) -> None:
        if self._error is not None:
            raise RuntimeError(self._error)

    def record(self, snapshot: dict[str, object]) -> None:
        """Queue a snapshot or abort explicitly if the writer cannot keep up."""
        self._check()
        try:
            self._queue.put_nowait({"type": "partial", "generator_id": 1, **snapshot})
        except Full as exc:
            raise RuntimeError("periodic ledger queue is full; run evidence is incomplete") from exc

    def close(self) -> None:
        """Flush queued snapshots and surface any write failures."""
        self._stop.set()
        self._thread.join()
        self._check()


def _worker(config: RunConfig, token: bytes, epoch: Epoch, stream: int, rate: int,
            source_port: int, partial_dir: str) -> dict[str, Any]:
    scope = EpochScope(token, epoch.epoch_id)
    templates = tuple(
        build_template(
            config.community, oid, Identity(token, 1, stream, epoch.epoch_id, 1), index,
            (("1.3.6.1.4.1.5850.1.1", b"one"), ("1.3.6.1.4.1.5850.1.2", b"two"),
             ("1.3.6.1.4.1.5850.1.3", b"three")),
        ) for index, (oid, _) in enumerate(config.oid_mix)
    )
    cumulative = tuple(accumulate(weight for _, weight in config.oid_mix))
    template = (templates[0] if len(templates) == 1
                else lambda seq: templates[bisect_right(cumulative, (seq - 1) % cumulative[-1])])
    try:
        sender = ConnectedSender(config, source_port)
    except OSError as exc:
        ledger = SuccessfulSequenceLedger(stream, scope)
        ledger.finalize()
        return {**ledger_record(ledger, 1), "status": "ABORTED",
                "error": f"socket initialization failed: errno {exc.errno}"}
    writer = None
    try:
        writer = _PartialWriter(Path(partial_dir) / f"stream-{stream}.jsonl")
        try:
            result = run_epoch(
                scope=scope, generator_id=1, stream_id=stream, template=template,
                rate_tps=rate, duration_ns=epoch.duration_s * 1_000_000_000,
                batch_size=128, max_retries=config.max_retries, send=sender.send, report=writer.record,
            )
        except WorkerError as exc:
            return {**ledger_record(exc.ledger, 1), "status": "ABORTED",
                    "error": str(exc), "backend": sender.backend}
        return {
            **ledger_record(result.ledger, 1), "status": "COMPLETED",
            "requested_rate_tps": rate, "elapsed_ns": result.elapsed_ns,
            "achieved_offered_rate_tps": result.ledger.accepted_count() * 1e9 / result.elapsed_ns,
            "pacing_lateness_ns_max": result.late_ns_max,
            "pacing_lateness_ns_p99_upper": result.late_ns_p99_upper,
            "p99_within_1ms": result.p99_within_1ms,
            "packets_paced": result.packets_paced,
            "send_partials": result.send_partials,
            "batch_size_histogram": result.batch_sizes,
            "worker_cpu_pct": result.cpu_ns * 100 / result.elapsed_ns,
            "bytes_accepted": result.bytes_accepted,
            "backend": sender.backend,
            "source_port": source_port,
        }
    finally:
        sender.close()
        if writer is not None:
            writer.close()


def run_generator(
    manifest: dict[str, Any], config: RunConfig, output: Path, *, probe: bool = False,
    probe_generator: Path | None = None, probe_sink: Path | None = None,
) -> bool:
    """Run all epochs and persist each finalized ledger before advancing."""
    if config.source_mode == "spoof" and not probe:
        if probe_generator is None or probe_sink is None:
            raise ValueError("spoofing requires matching generator and sink probe evidence")
        proof = reconcile_direct(manifest, config, probe_generator, probe_sink, probe=True)
        if proof["verdict"] != "PASS":
            raise ValueError(f"spoofing probe failed: {', '.join(proof['reasons'])}")
    token = bytes.fromhex(manifest["run_token_hex"])
    complete = True
    epochs = (probe_epoch(config),) if probe else config.epochs
    workers = 1 if probe else config.workers
    with output.open("x", encoding="utf-8") as out:
        partial_dir = output.with_name(output.name + ".partials")
        partial_dir.mkdir()
        write_record(out, {
            "type": "header", "schema": 1, "run_id": manifest["run_id"],
            "run_token_hex": manifest["run_token_hex"],
            "scenario_sha256": manifest["scenario_sha256"],
            "inventory_sha256": manifest["inventory_sha256"],
            "manifest_sha256": manifest_digest(manifest),
            "source_mode": config.source_mode,
            "source_count": len(config.source_ips) if config.source_mode == "spoof" else 1,
            "phase": "probe" if probe else "run",
            "probe_verified": config.source_mode == "spoof" and not probe,
            "partial_evidence_dir": partial_dir.name,
        })
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for index, epoch in enumerate(epochs):
                base, remainder = divmod(epoch.rate_tps, workers)
                futures = [
                    pool.submit(_worker, config, token, epoch, stream, base + int(stream < remainder),
                                manifest["source_ports"][stream], str(partial_dir))
                    for stream in range(workers)
                ]
                for future in futures:
                    result = future.result()
                    write_record(out, result)
                    if result["status"] != "COMPLETED":
                        complete = False
                if not complete:
                    break
                if index + 1 < len(epochs):
                    time.sleep(config.settlement_s)
            if complete and not probe and config.cooldown_s:
                time.sleep(config.cooldown_s)
        write_record(out, {"type": "end", "status": "COMPLETED" if complete else "ABORTED"})
    return complete
