"""
Tests that the eBPF socket filter is attached to the socket packets are read
from (not a throwaway socket), and that port updates reach the kernel map.

BCC and AF_PACKET sockets are mocked; no kernel access is needed.
"""
import threading
from unittest.mock import MagicMock, patch

import pytest

import trapninja.ebpf as ebpf


@pytest.fixture
def capture():
    cap = ebpf.MinimalTrapCapture("eth0", [162], MagicMock(), threading.Event())
    yield cap
    ebpf._active_capture = None
    ebpf._active_raw_socket = None


def _start_with_mock_socket(cap, fn_fd=7, attach_error=None):
    sock = MagicMock()
    if attach_error:
        sock.setsockopt.side_effect = lambda level, opt, val: (
            (_ for _ in ()).throw(attach_error) if opt == ebpf.SO_ATTACH_BPF else None
        )
    cap._bpf_fn = MagicMock(fd=fn_fd) if fn_fd is not None else None
    with patch("trapninja.ebpf.socket.socket", return_value=sock), \
            patch.object(ebpf.socket, "AF_PACKET", 17, create=True), \
            patch("trapninja.ebpf.threading.Thread"):
        assert cap._init_raw_capture() is True
    return sock


def test_filter_attached_to_capture_socket(capture):
    sock = _start_with_mock_socket(capture)

    sock.setsockopt.assert_any_call(ebpf.socket.SOL_SOCKET, ebpf.SO_ATTACH_BPF, 7)
    assert capture.kernel_filter_attached is True
    assert capture.raw_socket is sock


def test_no_filter_loaded_reports_unfiltered(capture):
    sock = _start_with_mock_socket(capture, fn_fd=None)

    assert capture.kernel_filter_attached is False
    attached = [c for c in sock.setsockopt.call_args_list if c.args[1] == ebpf.SO_ATTACH_BPF]
    assert attached == []


def test_attach_failure_reports_unfiltered_but_still_captures(capture):
    _start_with_mock_socket(capture, attach_error=OSError(1, "Operation not permitted"))

    assert capture.kernel_filter_attached is False
    assert capture.raw_socket is not None


def test_update_ports_rewrites_kernel_map(capture):
    old = MagicMock(value=162)
    table = MagicMock()
    table.keys.return_value = [old]
    capture.bpf = MagicMock()
    capture.bpf.get_table.return_value = table
    capture.kernel_filter_attached = True
    ebpf._active_capture = capture

    ebpf.update_ebpf_config([6667])

    table.__delitem__.assert_called_once_with(old)
    assert table.__setitem__.call_count == 1
    assert capture.listen_ports == [6667]


def test_update_config_without_active_capture_is_safe():
    ebpf._active_capture = None
    ebpf.update_ebpf_config([162])
