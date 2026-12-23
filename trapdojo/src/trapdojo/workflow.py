"""Explicitly initiated same-host probe and run workflow."""

import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
from typing import Any

from trapdojo.core.evidence import write_json_exclusive
from trapdojo.core.manifest import RunConfig, prepare_manifest, load_manifest, probe_epoch
from trapdojo.core.reconcile_r1 import reconcile_direct


def _stop(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def _phase(
    common: list[str], config: RunConfig, directory: Path, *, probe: bool,
) -> tuple[Path, Path]:
    name = "probe" if probe else "run"
    generator = directory / f"{name}-generator.jsonl"
    sink = directory / f"{name}-sink.json"
    duration = (probe_epoch(config).duration_s if probe else
                sum(epoch.duration_s for epoch in config.epochs)
                + config.settlement_s * (len(config.epochs) - 1) + config.cooldown_s)
    listen_duration = duration + config.settlement_s + 10
    if listen_duration > 86400:
        raise ValueError("run is too long to include sink startup and settlement time")
    command = [sys.executable, "-u", "-m", "trapdojo"]
    sink_args = ["sink", *common, "--duration", str(listen_duration), "--output", str(sink)]
    gen_args = ["generate", *common, "--output", str(generator)]
    if probe:
        sink_args.append("--probe")
        gen_args.append("--probe")
    elif config.source_mode == "spoof":
        gen_args.extend(["--probe-generator-evidence", str(directory / "probe-generator.jsonl"),
                         "--probe-sink-evidence", str(directory / "probe-sink.json")])
    listener = subprocess.Popen(
        [*command, *sink_args], stdout=subprocess.PIPE, text=True, start_new_session=True,
    )
    sender: subprocess.Popen[str] | None = None
    try:
        if listener.stdout is None:
            raise RuntimeError("sink readiness stream is unavailable")
        ready, _, _ = select.select([listener.stdout], [], [], 10)
        if not ready:
            raise RuntimeError(f"{name} sink did not become ready within 10 seconds")
        line = listener.stdout.readline()
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{name} sink exited before reporting readiness") from exc
        if not isinstance(message, dict) or message.get("status") != "READY":
            raise RuntimeError(f"{name} sink did not report readiness")
        print(json.dumps({"phase": name, "status": "SINK_READY"}), flush=True)
        sender = subprocess.Popen([*command, *gen_args], text=True, start_new_session=True)
        try:
            sender_status = sender.wait(timeout=duration + 60)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{name} generator exceeded its deadline") from exc
        if sender_status != 0:
            raise RuntimeError(f"{name} generator failed; inspect {generator}")
        try:
            listener_status = listener.wait(timeout=listen_duration + 10)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{name} sink exceeded its deadline") from exc
        if listener_status != 0:
            raise RuntimeError(f"{name} sink failed or has invalid evidence; inspect {sink}")
        return generator, sink
    finally:
        if sender is not None:
            _stop(sender)
        _stop(listener)
        if listener.stdout is not None:
            listener.stdout.close()


def run_local(scenario: Path, inventory: Path, run_id: str, directory: Path) -> dict[str, Any]:
    """Run a local sink and generator; preserve all evidence without a SUT verdict."""
    manifest = prepare_manifest(scenario, inventory, run_id)
    directory.mkdir(mode=0o700)
    manifest_path = directory / "manifest.json"
    write_json_exclusive(manifest_path, manifest)
    manifest, config = load_manifest(manifest_path, scenario, inventory)
    if config.generator_ip != config.sink_ip:
        raise ValueError("same-host workflow requires identical generator and sink inventory IPs")
    common = ["--scenario", str(scenario), "--inventory", str(inventory),
              "--manifest", str(manifest_path)]
    previous = signal.getsignal(signal.SIGTERM)

    def interrupt(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        if config.source_mode == "spoof":
            sent, received = _phase(common, config, directory, probe=True)
            proof = reconcile_direct(manifest, config, sent, received, probe=True)
            if proof["verdict"] != "PASS":
                raise ValueError(f"source probe failed: {', '.join(proof['reasons'])}")
            print(json.dumps({"phase": "probe", "status": "PASS"}), flush=True)
        sent, received = _phase(common, config, directory, probe=False)
        return reconcile_direct(manifest, config, sent, received, observations_only=True)
    finally:
        signal.signal(signal.SIGTERM, previous)
