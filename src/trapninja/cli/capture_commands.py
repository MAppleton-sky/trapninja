"""Capture-session CLI, kept independent of the live daemon/control socket."""

import json
import logging
import sys
from argparse import Namespace
from pathlib import Path

from ..recording.config import CaptureConfig, CaptureRequest
from ..recording.controller import CaptureController
from ..recording.storage import SessionStore

logger = logging.getLogger("trapninja")


def _display(value: dict | list[dict], json_output: bool) -> None:
    if json_output:
        print(json.dumps(value, indent=2))
        return
    records = value if isinstance(value, list) else [value]
    print(f"{'SESSION ID':36}  {'STATE':12}  {'PACKETS':>8}  {'PIN':3}  NAME")
    for record in records:
        print(
            f"{record['id']:36}  {record['state']:12}  "
            f"{record['packets_recorded']:8}  {'yes' if record.get('pinned') else 'no':3}  {record['name']}"
        )
    if isinstance(value, dict):
        print(f"Quality: {value['quality']}")
        print(f"Stop reason: {value['stop_reason'] or '-'}")
        if value["state"] == "interrupted":
            print("Controller is absent. Preserve partial files; inspect the supervised unit.")


def _show(value: dict, json_output: bool) -> None:
    if json_output:
        print(json.dumps(value, indent=2))
        return
    _display(value["manifest"], False)
    index = value["index"]
    print(f"Frames: {index['frames']}  SNMP versions: {json.dumps(index['snmp_versions'])}")
    print(f"{'SOURCE':16} {'FRAMES':>10}")
    for source, item in sorted(index["devices"].items()):
        print(f"{source:16} {item['frames']:10}")
    print(f"{'TRAP OID':48} {'NOTIFICATIONS':>14}")
    for name, count in sorted(index["trap_oids"].items()):
        print(f"{name:48} {count:14}")
    print("Inspection counters:")
    print(
        json.dumps(
            {
                key: value
                for key, value in index.items()
                if key
                not in {
                    "devices",
                    "trap_oids",
                    "segment_sha256",
                    "schema_version",
                    "id",
                }
            },
            indent=2,
        )
    )


def execute_capture(args: Namespace) -> int:
    """Load validated configuration and execute one capture operation."""
    from ..config import CONFIG_DIR

    try:
        config = CaptureConfig.load(Path(CONFIG_DIR))
        if args.command == "start":
            request = CaptureRequest(
                name=args.name,
                purpose=args.purpose,
                sources=tuple(args.source),
                interface=args.capture_interface,
                ports=args.capture_ports,
                duration_seconds=args.duration,
            )
            result = CaptureController(config).run(
                request,
                on_start=lambda session_id: print(
                    f"Capture session: {session_id}; foreground controller, Ctrl-C or capture stop to end",
                    file=sys.stderr,
                    flush=True,
                ),
            )
            _display(result, args.json)
            return 0 if result["state"] == "complete" else 1
        store = SessionStore(config.storage_root)
        if args.command == "list":
            _display(store.list_sessions(), args.json)
            return 0
        if args.command in {"show", "export", "import", "delete", "pin", "unpin", "prune"}:
            from ..recording.catalogue import Catalogue

            catalogue = Catalogue(config)
            if args.command == "show":
                _show(catalogue.show(args.session_id), args.json)
                return 0
            if args.command in {"export", "import"}:
                from ..recording.archives import Archives

                archives = Archives(config)
                result = (
                    archives.export(args.session_id, args.output)
                    if args.command == "export"
                    else archives.import_archive(args.archive)
                )
            elif args.command in {"pin", "unpin"}:
                _display(catalogue.pin(args.session_id, args.command == "pin"), args.json)
                return 0
            elif args.command == "delete":
                result = catalogue.delete(args.session_id, args.yes)
            else:
                result = catalogue.prune(args.apply, args.yes)
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "stop":
            result = store.request_stop(args.session_id)
            if result["state"] not in {"complete", "failed", "interrupted"}:
                print("Stop requested; use capture status to check finalization.", file=sys.stderr)
        else:
            result = store.read(args.session_id)
        _display(result, args.json)
        return 1 if result["state"] in {"failed", "interrupted"} else 0
    except (OSError, ValueError, RuntimeError) as error:
        logger.error("Capture operation failed: %s", error)
        print(
            f"ERROR [capture]: {error}. Check capture_sessions.json, storage permissions "
            "and tcpdump prerequisites; then retry.",
            file=sys.stderr,
        )
        return 1
