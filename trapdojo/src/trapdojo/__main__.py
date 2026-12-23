"""TrapDojo development command line."""

import argparse
import json
from pathlib import Path
import sys

from trapdojo.configure import configure
from trapdojo.core.evidence import write_json_exclusive
from trapdojo.core.manifest import load_manifest, prepare_manifest
from trapdojo.core.reconcile_r1 import reconcile_direct
from trapdojo.generator.runtime import run_generator
from trapdojo.selfcheck import loopback_selfcheck
from trapdojo.sink.runtime import run_sink
from trapdojo.workflow import run_local


def _inputs(parser: argparse.ArgumentParser, *, manifest: bool = True) -> None:
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    if manifest:
        parser.add_argument("--manifest", type=Path, required=True)


def main() -> int:
    """Run the R1 commands."""
    parser = argparse.ArgumentParser(prog="trapdojo")
    commands = parser.add_subparsers(dest="command", required=True)
    config = commands.add_parser("configure", help="interactively create lab inputs")
    _inputs(config, manifest=False)
    run = commands.add_parser("run", help="explicitly run sender and sink on the same host")
    _inputs(run, manifest=False)
    run.add_argument("--run-id", required=True)
    run.add_argument("--output-dir", type=Path, required=True)
    run.add_argument("--confirm", action="store_true", help="confirm traffic is authorised")
    prepare = commands.add_parser("prepare", help="validate inputs and create a run manifest")
    _inputs(prepare, manifest=False)
    prepare.add_argument("--run-id", required=True)
    prepare.add_argument("--output", type=Path, required=True)
    generator = commands.add_parser("generate", help="send a validated scenario")
    _inputs(generator)
    generator.add_argument("--output", type=Path, required=True)
    generator.add_argument("--probe", action="store_true", help="send only the low-rate probe")
    generator.add_argument("--probe-generator-evidence", type=Path)
    generator.add_argument("--probe-sink-evidence", type=Path)
    sink = commands.add_parser("sink", help="receive a validated run")
    _inputs(sink)
    sink.add_argument("--duration", type=float, required=True, help="listen time in seconds")
    sink.add_argument("--output", type=Path, required=True)
    sink.add_argument("--probe", action="store_true", help="receive only the low-rate probe")
    summary = commands.add_parser("summary", help="compare generator and sink observations")
    _inputs(summary)
    summary.add_argument("--generator-evidence", type=Path, required=True)
    summary.add_argument("--sink-evidence", type=Path, required=True)
    selfcheck = commands.add_parser("selfcheck", help="run a loopback or direct-rig check")
    selfcheck.add_argument("--loopback", action="store_true")
    selfcheck.add_argument("--rate", type=int, default=100, help="packets per second")
    selfcheck.add_argument("--duration", type=float, default=1.0, help="seconds")
    selfcheck.add_argument("--scenario", type=Path)
    selfcheck.add_argument("--inventory", type=Path)
    selfcheck.add_argument("--manifest", type=Path)
    selfcheck.add_argument("--generator-evidence", type=Path)
    selfcheck.add_argument("--sink-evidence", type=Path)
    selfcheck.add_argument("--probe", action="store_true", help="evaluate probe evidence")
    selfcheck.add_argument("--generator-pcap", type=Path)
    selfcheck.add_argument("--sink-pcap", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "configure":
            configure(args.scenario, args.inventory)
            print(json.dumps({"status": "CREATED", "scenario": str(args.scenario),
                              "inventory": str(args.inventory)}))
            return 0
        if args.command == "run":
            if not args.confirm:
                raise ValueError("run requires --confirm to authorise traffic")
            report = run_local(args.scenario, args.inventory, args.run_id, args.output_dir)
            print(json.dumps(report, indent=2))
            return 0 if report["evidence_status"] == "VALID" else 1
        if args.command == "prepare":
            manifest = prepare_manifest(args.scenario, args.inventory, args.run_id)
            write_json_exclusive(args.output, manifest)
            print(json.dumps({"status": "PREPARED", "run_id": manifest["run_id"],
                              "manifest": str(args.output)}))
            return 0
        if args.command == "selfcheck" and args.loopback:
            if any((args.scenario, args.inventory, args.manifest,
                    args.generator_evidence, args.sink_evidence, args.probe,
                    args.generator_pcap, args.sink_pcap)):
                parser.error("--loopback cannot be combined with evidence inputs")
            report = loopback_selfcheck(args.rate, args.duration)
            print(json.dumps(report, indent=2))
            return {"PASS": 0, "INVALID": 1, "INCOMPLETE": 2}[report["loopback_integrity"]]
        if args.command == "selfcheck" and not all((args.scenario, args.inventory, args.manifest,
                                                      args.generator_evidence, args.sink_evidence)):
            parser.error("selfcheck requires --loopback or all manifest and evidence inputs")
        manifest, config = load_manifest(args.manifest, args.scenario, args.inventory)
        if args.command == "generate":
            complete = run_generator(
                manifest, config, args.output, probe=args.probe,
                probe_generator=args.probe_generator_evidence, probe_sink=args.probe_sink_evidence,
            )
            print(json.dumps({"status": "COMPLETED" if complete else "ABORTED",
                              "run_id": manifest["run_id"], "evidence": str(args.output),
                              "rig_verdict": "NOT_EVALUATED"}))
            return 0 if complete else 1
        if args.command == "sink":
            valid = run_sink(
                manifest, config, args.output, args.duration,
                lambda: print(json.dumps({"status": "READY", "run_id": manifest["run_id"]}),
                              flush=True), probe=args.probe,
            )
            print(json.dumps({"status": "COMPLETED", "evidence": str(args.output),
                              "evidence_validity": "VALID" if valid else "INVALID"}))
            return 0 if valid else 1
        if args.command == "summary":
            report = reconcile_direct(
                manifest, config, args.generator_evidence, args.sink_evidence,
                observations_only=True,
            )
            print(json.dumps(report, indent=2))
            return 0 if report["evidence_status"] == "VALID" else 1
        report = reconcile_direct(
            manifest, config, args.generator_evidence, args.sink_evidence, probe=args.probe,
            generator_pcap=args.generator_pcap, sink_pcap=args.sink_pcap,
        )
        print(json.dumps(report, indent=2))
        return 0 if report["verdict"] == "PASS" else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"{args.command} failed: {exc}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print(f"{args.command} cancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
