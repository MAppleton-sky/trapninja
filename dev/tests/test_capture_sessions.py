"""Passive recording tests; native capture is always mocked, never attached."""

import dataclasses
import hashlib
import io
import json
import os
import signal
import struct
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest

from trapninja.recording.config import CaptureConfig, CaptureRequest
from trapninja.recording.controller import CaptureController
from trapninja.recording.pcap import CaptureLimit, MAX_SNAPLEN, PcapSink
from trapninja.recording.storage import SessionStore


def pcap_data(payloads: tuple[bytes, ...] = (), *, endian: str = "<") -> bytes:
    """Build opaque synthetic pcap frames without any SNMP credentials."""
    header = struct.pack(endian + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, MAX_SNAPLEN, 1)
    return header + b"".join(
        struct.pack(endian + "IIII", index, 100, len(payload), len(payload)) + payload
        for index, payload in enumerate(payloads)
    )


class NativeRecorder:
    """Popen substitute backed by pipes, with no executable or network activity."""

    def __init__(
        self,
        data: bytes,
        *,
        exit_early: bool = False,
        diagnostics: bytes = b"0 packets dropped by kernel\n",
    ) -> None:
        out_read, self.out_write = os.pipe()
        err_read, self.err_write = os.pipe()
        self.stdout = os.fdopen(out_read, "rb")
        self.stderr = os.fdopen(err_read, "rb")
        os.write(self.out_write, data)
        self.returncode = None
        self.diagnostics = diagnostics
        self.signals = []
        if exit_early:
            self._finish(1)

    def _finish(self, code: int) -> None:
        if self.returncode is None:
            os.write(self.err_write, self.diagnostics)
            os.close(self.err_write)
            os.close(self.out_write)
            self.returncode = code

    def poll(self):
        return self.returncode

    def send_signal(self, number):
        self.signals.append(number)
        self._finish(0)

    def kill(self):
        self._finish(-signal.SIGKILL)

    def wait(self, timeout=None):
        return self.returncode

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._finish(-signal.SIGKILL)
        self.stdout.close()
        self.stderr.close()


@pytest.fixture
def capture_config(tmp_path):
    """Give each test isolated, small bounded storage and metrics directories."""
    return CaptureConfig(
        storage_root=str(tmp_path / "sessions"),
        metrics_directory=str(tmp_path / "metrics"),
        min_free_bytes=1,
        max_session_bytes=1024,
    )


@pytest.fixture
def capture_request():
    """Use only documentation IPv4 sources and a synthetic local interface."""
    return CaptureRequest(
        name="router-link-test",
        sources=("192.0.2.10", "198.51.100.0/28"),
        interface="test0",
        ports=(162, 1162),
        duration_seconds=0.01,
    )


def record(config, request, recorder, on_start=None):
    """Run the actual controller around a mocked native recorder."""
    with (
        patch("trapninja.recording.config.socket.if_nameindex", return_value=[(1, "test0")]),
        patch("trapninja.recording.controller.shutil.which", return_value="/usr/sbin/tcpdump"),
        patch("trapninja.recording.controller.subprocess.Popen", return_value=recorder) as launch,
    ):
        controller = CaptureController(config)
        result = controller.run(request, on_start=on_start)
    return controller, result, launch


@pytest.mark.parametrize("endian", ["<", ">"])
def test_incremental_pcap_preserves_bytes_and_checks_full_records(endian):
    """Arbitrary read boundaries preserve exact timestamps and packet contents."""
    original = pcap_data((b"synthetic-packet", b"second"), endian=endian)
    output = io.BytesIO()
    sink = PcapSink(output, len(original))
    for offset in range(0, len(original), 7):
        sink.feed(original[offset : offset + 7])
    assert output.getvalue() == original
    assert sink.packets == 2
    assert not sink.buffer


def test_byte_limit_never_writes_a_partial_packet():
    """A record exceeding the exact byte ceiling is not partially written."""
    output = io.BytesIO()
    sink = PcapSink(output, 24 + 16 + 3)
    with pytest.raises(CaptureLimit):
        sink.feed(pcap_data((b"one", b"too-large")))
    assert output.getvalue() == pcap_data((b"one",))
    assert sink.packets == 1


@pytest.mark.parametrize(
    "data",
    [
        b"invalid-format" + bytes(20),
        pcap_data() + struct.pack("<IIII", 1, 0, MAX_SNAPLEN + 1, MAX_SNAPLEN + 1),
        pcap_data() + struct.pack("<IIII", 1, 1000000, 0, 0),
    ],
)
def test_invalid_native_output_is_explicitly_rejected(data):
    """Malformed framing is rejected before oversized allocation or unsafe output."""
    with pytest.raises(ValueError):
        PcapSink(io.BytesIO(), 1000000).feed(data)


def test_duration_stop_finalizes_quiet_capture(capture_config, capture_request):
    """A valid empty recording stops on duration and is distinguishable from failure."""
    controller, result, launch = record(
        capture_config, capture_request, NativeRecorder(pcap_data())
    )
    assert result["state"] == "complete"
    assert result["stop_reason"] == "duration_limit"
    assert result["packets_recorded"] == 0
    assert result["quality"] == "no_reported_loss"
    path = controller.store.session_path(result["id"])
    assert (path / "packets-000001.pcap").read_bytes() == pcap_data()
    assert result["segments"][0]["sha256"] == hashlib.sha256(pcap_data()).hexdigest()
    assert path.stat().st_mode & 0o777 == 0o700
    assert (path / "packets-000001.pcap").stat().st_mode & 0o777 == 0o600
    arguments = launch.call_args.args[0]
    assert "-Q" in arguments and arguments[arguments.index("-Q") + 1] == "in"
    assert launch.call_args.kwargs.get("shell", False) is False
    assert not list(path.glob("*.partial"))
    assert (
        "trapninja_capture_active 0"
        in (Path(capture_config.metrics_directory) / "trapninja_capture.prom").read_text()
    )


def test_stop_from_second_controller_is_cooperative_and_idempotent(capture_config, capture_request):
    """Stop requests never signal a persisted PID and retain every drained record."""
    store = SessionStore(capture_config.storage_root)
    recorder = NativeRecorder(pcap_data((b"alarm",)))

    def stop(session_id):
        store.request_stop(session_id)
        store.request_stop(session_id)

    controller, result, _ = record(capture_config, capture_request, recorder, stop)
    assert result["state"] == "complete"
    assert result["stop_reason"] == "operator_stop"
    assert result["packets_recorded"] == 1
    assert recorder.signals == [signal.SIGINT]
    assert store.request_stop(result["id"])["state"] == "complete"


def test_exact_budget_stop_records_loss_and_never_exceeds_cap(
    capture_config, capture_request, caplog
):
    """The controller stops before exceeding the cap, with explicit capture-loss health."""
    config = dataclasses.replace(capture_config, max_session_bytes=24 + 16 + 3)
    controller, result, _ = record(
        config, capture_request, NativeRecorder(pcap_data((b"one", b"two")))
    )
    segment = controller.store.session_path(result["id"]) / "packets-000001.pcap"
    assert segment.stat().st_size == config.max_session_bytes
    assert result["stop_reason"] == "byte_limit"
    assert result["quality"] == "loss_detected"
    assert "missing/truncated" in caplog.text
    assert (
        "trapninja_capture_loss_detected 1"
        in (Path(config.metrics_directory) / "trapninja_capture.prom").read_text()
    )


@pytest.mark.parametrize(
    "diagnostics,quality,dropped",
    [
        (b"1 packet dropped by kernel\n", "loss_detected", 1),
        (b"7 packets dropped by kernel\n", "loss_detected", 7),
        (b"unrecognized diagnostics\n", "loss_unknown", None),
    ],
)
def test_backend_drop_counts_and_unknown_health_are_visible(
    capture_config,
    capture_request,
    diagnostics,
    quality,
    dropped,
    caplog,
):
    """Native drop reports are counted; missing reports never imply losslessness."""
    _, result, _ = record(
        capture_config,
        capture_request,
        NativeRecorder(pcap_data(), diagnostics=diagnostics),
    )
    assert result["quality"] == quality
    assert result["backend_dropped"] == dropped
    assert caplog.records


def test_native_failure_is_not_a_successful_empty_capture(capture_config, capture_request, caplog):
    """A failed tcpdump start leaves a failed manifest, warning and failure gauge."""
    controller, result, _ = record(
        capture_config,
        capture_request,
        NativeRecorder(b"", exit_early=True),
    )
    assert result["state"] == "failed"
    assert result["failures"] == 1
    assert result["segments"] == []
    assert controller.store.read(result["id"])["state"] == "failed"
    assert "failed" in caplog.text
    assert (
        "trapninja_capture_failures 1"
        in (Path(capture_config.metrics_directory) / "trapninja_capture.prom").read_text()
    )


def test_incomplete_stream_preserves_partial_without_claiming_replay_ready(
    capture_config,
    capture_request,
):
    """An incomplete final packet fails explicitly and never becomes a finalized pcap."""
    controller, result, _ = record(
        capture_config,
        capture_request,
        NativeRecorder(pcap_data() + b"incomplete"),
    )
    assert result["state"] == "failed"
    directory = controller.store.session_path(result["id"])
    assert (directory / "packets-000001.pcap.partial").exists()
    assert not (directory / "packets-000001.pcap").exists()


def test_low_disk_reserve_refuses_to_launch(capture_config, capture_request):
    """Insufficient free space fails before launching the native capture backend."""
    config = dataclasses.replace(capture_config, min_free_bytes=10**30)
    with (
        patch("trapninja.recording.config.socket.if_nameindex", return_value=[(1, "test0")]),
        patch("trapninja.recording.controller.shutil.which", return_value="/usr/sbin/tcpdump"),
        patch("trapninja.recording.controller.subprocess.Popen") as launch,
        pytest.raises(RuntimeError, match="free disk"),
    ):
        CaptureController(config).run(capture_request)
    launch.assert_not_called()


def test_parallel_session_is_rejected(capture_config):
    """A cross-process lock prevents duplicate recorders rather than silently overlapping."""
    store = SessionStore(capture_config.storage_root)
    with store.lock(store.root / ".active.lock"):
        with pytest.raises(RuntimeError, match="active"):
            with store.lock(store.root / ".active.lock"):
                pytest.fail("overlapping recorder accepted")


def test_stale_manifest_is_reported_as_interrupted(capture_config):
    """Missing controller ownership is visible without signalling a reused process ID."""
    store = SessionStore(capture_config.storage_root)
    session_id = str(uuid4())
    store.session_path(session_id).mkdir(mode=0o700)
    store.save({"id": session_id, "state": "recording"})
    assert store.read(session_id)["state"] == "interrupted"


def test_status_rereads_final_manifest_after_controller_unlock(capture_config):
    """Finishing between the snapshot and lock acquisition must not look like a crash."""
    from contextlib import contextmanager

    store = SessionStore(capture_config.storage_root)
    session_id = str(uuid4())
    store.session_path(session_id).mkdir(mode=0o700)
    manifest = {"id": session_id, "state": "recording"}
    store.save(manifest)
    original_lock = store.lock

    @contextmanager
    def finishing_controller(path):
        manifest["state"] = "complete"
        store.save(manifest)
        with original_lock(path) as stream:
            yield stream

    with patch.object(store, "lock", side_effect=finishing_controller):
        assert store.read(session_id)["state"] == "complete"


def test_unresponsive_native_child_is_killed_and_capture_fails(capture_config, capture_request):
    """A child ignoring graceful stop cannot outlive the controller or imply a valid scenario."""
    import itertools

    recorder = NativeRecorder(pcap_data())
    clock = itertools.count(step=2)
    with (
        patch.object(recorder, "send_signal", side_effect=recorder.signals.append),
        patch("trapninja.recording.controller.time.monotonic", side_effect=lambda: next(clock)),
    ):
        controller, result, _ = record(capture_config, capture_request, recorder)
    assert result["state"] == "failed"
    assert result["failures"] == 1
    assert recorder.returncode == -signal.SIGKILL
    assert controller.store.read(result["id"])["state"] == "failed"
    assert recorder.stdout.closed and recorder.stderr.closed


def test_metrics_write_failure_stops_child_and_surfaces_error(capture_config, capture_request):
    """Publication failures cannot leave the owned recorder running or report CLI success."""
    from trapninja.recording.storage import atomic_write

    recorder = NativeRecorder(pcap_data())
    clock = iter([0, 2, 4, 6, 8])
    publications = 0

    def fail_running_metrics(path, content, *, private=True):
        nonlocal publications
        if not private:
            publications += 1
            if publications > 1:
                raise OSError("synthetic metrics write failure")
        return atomic_write(path, content, private=private)

    with (
        patch("trapninja.recording.controller.atomic_write", side_effect=fail_running_metrics),
        patch("trapninja.recording.controller.time.monotonic", side_effect=lambda: next(clock)),
        pytest.raises(OSError, match="metrics write failure"),
    ):
        record(capture_config, capture_request, recorder)
    assert recorder.poll() is not None
    assert recorder.stdout.closed and recorder.stderr.closed
    assert SessionStore(capture_config.storage_root).list_sessions()[0]["state"] == "failed"


@pytest.mark.parametrize("session_id", ["../outside", "/tmp/elsewhere", "not-a-session"])
def test_session_paths_reject_traversal_and_arbitrary_names(capture_config, session_id):
    """Session references cannot address arbitrary files outside private recording storage."""
    with pytest.raises(ValueError):
        SessionStore(capture_config.storage_root).read(session_id)


def test_symlink_session_cannot_escape_storage(capture_config, tmp_path):
    """A malicious session-directory symlink is rejected even with a valid UUID name."""
    store = SessionStore(capture_config.storage_root)
    session_id = str(uuid4())
    (store.root / session_id).symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic"):
        store.read(session_id)


def test_world_readable_existing_storage_is_rejected(capture_config):
    """The recorder does not reuse an insecure directory containing sensitive captures."""
    root = Path(capture_config.storage_root)
    root.mkdir(mode=0o755)
    with pytest.raises(ValueError, match="0700"):
        SessionStore(str(root))


def test_config_invalid_existing_file_fails_instead_of_using_defaults(tmp_path):
    """An unknown setting or corrupt JSON must not silently disable resource controls."""
    path = tmp_path / "capture_sessions.json"
    path.write_text('{"misspelled_limit": 1}')
    with pytest.raises(ValueError, match="Unknown"):
        CaptureConfig.load(tmp_path)
    path.write_text("{")
    with pytest.raises(ValueError):
        CaptureConfig.load(tmp_path)


@pytest.mark.parametrize(
    "override",
    [
        {"sources": ("::1",)},
        {"sources": ("192.0.2.1 or host 198.51.100.1",)},
        {"ports": (10162,)},
        {"interface": "any"},
        {"interface": "test0; unsafe"},
        {"duration_seconds": float("inf")},
        {"duration_seconds": 14401},
    ],
)
def test_selectors_reject_unsupported_or_unsafe_values(capture_config, capture_request, override):
    """Unsafe filters and out-of-policy capture durations fail before launch."""
    with patch("trapninja.recording.config.socket.if_nameindex", return_value=[(1, "test0")]):
        with pytest.raises(ValueError):
            dataclasses.replace(capture_request, **override).validate(capture_config)


def test_capture_cli_dispatch_and_no_live_configuration_side_effects(
    capture_config,
    monkeypatch,
    capsys,
):
    """Root JSON output and capture ports never enter the daemon's port-writing path."""
    from trapninja.cli.executor import execute_command
    from trapninja.cli.parsers import create_argument_parser

    args = create_argument_parser().parse_args(
        [
            "--json",
            "capture",
            "start",
            "--name",
            "test",
            "--source",
            "192.0.2.10",
            "--interface",
            "test0",
            "--ports",
            "162,1162",
            "--duration",
            "1h",
        ]
    )
    with (
        patch("trapninja.cli.capture_commands.CaptureConfig.load", return_value=capture_config),
        patch("trapninja.cli.capture_commands.CaptureController") as controller,
        patch("trapninja.cli.executor.update_global_config") as update,
    ):
        controller.return_value.run.return_value = {
            "state": "complete",
            "id": str(uuid4()),
            "packets_recorded": 0,
            "name": "test",
            "quality": "no_reported_loss",
            "stop_reason": "operator_stop",
        }
        assert execute_command(args) == 0
        received = controller.return_value.run.call_args.args[0]
        assert received.ports == (162, 1162)
        assert received.duration_seconds == 3600
        assert not hasattr(args, "ports") or args.ports is None
        assert json.loads(capsys.readouterr().out)["state"] == "complete"


def test_checksum_failure_is_reported_as_failed(capture_config, capture_request):
    """Finalization errors cannot leave an apparently complete reusable recording."""
    with patch("trapninja.recording.controller.SessionStore.checksum", side_effect=OSError):
        _, result, _ = record(capture_config, capture_request, NativeRecorder(pcap_data()))
    assert result["state"] == "failed"
    assert result["stop_reason"] == "finalization_error"


def test_disk_pressure_during_recording_stops_with_visible_loss(
    capture_config,
    capture_request,
    caplog,
):
    """Falling below the reserve stops an active recorder, without claiming complete data."""
    from collections import namedtuple

    Usage = namedtuple("Usage", "total used free")
    readings = iter([Usage(10000, 0, 10000), Usage(10000, 10000, 0)])
    last = Usage(10000, 10000, 0)
    with patch(
        "trapninja.recording.controller.shutil.disk_usage",
        side_effect=lambda _path: next(readings, last),
    ):
        _, result, _ = record(capture_config, capture_request, NativeRecorder(pcap_data()))
    assert result["stop_reason"] == "disk_reserve"
    # No header can be persisted once the reserve is exhausted; no false success.
    assert result["state"] == "failed"
    assert result["quality"] == "loss_detected"
    assert result["segments"] == []
    assert caplog.records


def test_truncated_packet_marks_capture_quality(capture_config, capture_request):
    """Snap-length truncation is surfaced even when kernel drop reports are zero."""
    data = pcap_data() + struct.pack("<IIII", 1, 0, 3, 10) + b"abc"
    _, result, _ = record(capture_config, capture_request, NativeRecorder(data))
    assert result["state"] == "complete"
    assert result["truncated_packets"] == 1
    assert result["quality"] == "loss_detected"


def test_signal_stop_restores_handlers(capture_config, capture_request):
    """Cooperative termination finalizes and does not leave modified process signal handlers."""
    old = signal.getsignal(signal.SIGTERM)
    controller = CaptureController(capture_config)
    recorder = NativeRecorder(pcap_data())
    original_poll = recorder.poll
    signalled = False

    def poll_and_signal():
        nonlocal signalled
        if not signalled:
            assert signal.getsignal(signal.SIGTERM) != old
            signalled = True
            signal.raise_signal(signal.SIGTERM)
        return original_poll()

    with (
        patch("trapninja.recording.config.socket.if_nameindex", return_value=[(1, "test0")]),
        patch("trapninja.recording.controller.shutil.which", return_value="/usr/sbin/tcpdump"),
        patch("trapninja.recording.controller.subprocess.Popen", return_value=recorder),
        patch.object(recorder, "poll", side_effect=poll_and_signal),
    ):
        result = controller.run(capture_request)
    assert result["state"] == "complete"
    assert result["stop_reason"] == "signal"
    assert signalled
    assert signal.getsignal(signal.SIGTERM) == old


def test_missing_backend_never_launches_or_creates_a_session(capture_config, capture_request):
    """Optional feature prerequisites fail explicitly before recording any packets."""
    controller = CaptureController(capture_config)
    with (
        patch("trapninja.recording.config.socket.if_nameindex", return_value=[(1, "test0")]),
        patch("trapninja.recording.controller.shutil.which", return_value=None),
        patch("trapninja.recording.controller.subprocess.Popen") as launch,
        pytest.raises(RuntimeError, match="tcpdump is required"),
    ):
        controller.run(capture_request)
    launch.assert_not_called()
    assert controller.store.list_sessions() == []


def test_permission_or_native_diagnostics_never_expose_payloads(
    capture_config,
    capture_request,
    caplog,
    capsys,
):
    """Only native drop counts are extracted; arbitrary native output never reaches logs."""
    marker = b"synthetic-payload-marker"
    controller, result, _ = record(
        capture_config,
        capture_request,
        NativeRecorder(b"", exit_early=True, diagnostics=marker),
    )
    assert result["state"] == "failed"
    assert marker.decode() not in caplog.text
    assert marker.decode() not in json.dumps(controller.store.read(result["id"]))
    assert marker.decode() not in capsys.readouterr().err


def test_capture_stop_status_list_dispatch(capture_config, capsys):
    """Each management action returns structured status for the same immutable session."""
    from trapninja.cli.executor import execute_command
    from trapninja.cli.parsers import create_argument_parser

    store = SessionStore(capture_config.storage_root)
    session_id = str(uuid4())
    store.session_path(session_id).mkdir(mode=0o700)
    store.save(
        {
            "id": session_id,
            "state": "complete",
            "name": "quiet",
            "quality": "loss_unknown",
            "packets_recorded": 0,
            "stop_reason": "operator_stop",
        }
    )
    parser = create_argument_parser()
    with patch("trapninja.cli.capture_commands.CaptureConfig.load", return_value=capture_config):
        for action in ("stop", "status", "list"):
            argv = ["--json", "capture", action]
            if action != "list":
                argv.append(session_id)
            assert execute_command(parser.parse_args(argv)) == 0
            result = json.loads(capsys.readouterr().out)
            if action == "list":
                result = result[0]
            assert result["id"] == session_id


def test_actual_global_config_update_does_not_change_live_ports(capture_config, capsys):
    """Capture-specific selector destinations cannot overwrite live listener configuration."""
    from trapninja import config
    from trapninja.cli.executor import execute_command
    from trapninja.cli.parsers import create_argument_parser

    ports = config.LISTEN_PORTS
    interface = config.INTERFACE
    args = create_argument_parser().parse_args(
        [
            "--json",
            "capture",
            "start",
            "--name",
            "test",
            "--source",
            "192.0.2.10",
            "--interface",
            "test0",
            "--ports",
            "1162",
            "--duration",
            "1m",
        ]
    )
    with (
        patch("trapninja.cli.capture_commands.CaptureConfig.load", return_value=capture_config),
        patch("trapninja.cli.capture_commands.CaptureController") as controller,
    ):
        controller.return_value.run.return_value = {"state": "complete"}
        assert execute_command(args) == 0
    assert config.LISTEN_PORTS is ports
    assert config.INTERFACE == interface
    assert json.loads(capsys.readouterr().out) == {"state": "complete"}


@pytest.mark.parametrize(
    "arguments",
    [
        ["--duration", "0"],
        ["--duration", "nan"],
        ["--duration", "4hours"],
        ["--ports", "162;invalid"],
        ["--ports", "10162"],
    ],
)
def test_capture_parser_rejects_bad_durations_and_ports(arguments):
    """Invalid period/port syntax fails before command dispatch."""
    from trapninja.cli.parsers import create_argument_parser

    with pytest.raises(SystemExit) as failure:
        create_argument_parser().parse_args(["capture", "start", *arguments])
    assert failure.value.code == 2
