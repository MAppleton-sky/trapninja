#!/usr/bin/env python3
"""
TrapNinja eBPF Module - Minimal Version

Provides high-performance packet capture using eBPF (BPF Compiler Collection)
with an extremely simplified program to ensure compatibility.
"""
import os
import sys
import time
import logging
import threading
import queue
import ctypes as ct
import socket
import ipaddress
import struct
import select
import traceback
import platform
from typing import Optional


# PACKET_STATISTICS (SOL_PACKET level, value 6 in <linux/if_packet.h>) is
# not exposed as a named constant in Python's socket module. Defined here
# rather than assumed, with a getattr fallback for SOL_PACKET itself in
# case a given Python/platform build doesn't expose it either.
SOL_PACKET = getattr(socket, 'SOL_PACKET', 263)
PACKET_STATISTICS = 6

# setsockopt(SOL_SOCKET, SO_ATTACH_BPF) attaches a loaded eBPF socket filter.
SO_ATTACH_BPF = getattr(socket, 'SO_ATTACH_BPF', 50)

# Requested AF_PACKET receive buffer; the kernel caps it at net.core.rmem_max.
CAPTURE_RCVBUF_BYTES = 16 * 1024 * 1024

# The capture instance that owns the kernel filter, so port changes can be
# pushed into the filter's ports map (see update_ebpf_config()).
_active_capture = None

# Get logger instance
logger = logging.getLogger("trapninja")

# Try to import BCC - wrap in try/except to handle failures gracefully
BPF = None
EBPF_IMPORT_ERROR = None

# sockaddr_ll.sll_pkttype value for frames transmitted by this host
_PACKET_OUTGOING = 4

def _import_bcc():
    """
    Import BCC with isolated path handling.
    
    RHEL 8 installs python3-bcc to Python 3.6 site-packages regardless of
    runtime Python version. We temporarily add that path for the BCC import,
    then remove it to avoid polluting sys.path with Python 3.6 packages that
    conflict with the runtime's packages (e.g., cffi).
    
    Returns:
        tuple: (BPF class or None, error message or None)
    """
    # First try importing without modifying sys.path
    try:
        from bcc import BPF as _BPF
        return _BPF, None
    except ImportError:
        pass  # Need to search for BCC
    
    # BCC installation paths to check
    BCC_PATHS = [
        # RHEL 8 default location (python3-bcc RPM) - CHECK FIRST
        '/usr/lib/python3.6/site-packages',
        '/usr/lib64/python3.6/site-packages',
        # Current Python version paths
        '/usr/lib/python{}.{}/site-packages'.format(
            sys.version_info.major, sys.version_info.minor
        ),
        '/usr/lib64/python{}.{}/site-packages'.format(
            sys.version_info.major, sys.version_info.minor
        ),
        # CMake/source build locations (last)
        '/usr/local/lib/python{}.{}/site-packages'.format(
            sys.version_info.major, sys.version_info.minor
        ),
        '/usr/local/lib64/python{}.{}/site-packages'.format(
            sys.version_info.major, sys.version_info.minor
        ),
    ]
    
    def _is_real_bcc(path):
        """Check if path contains real BCC (not Will Sheffler's pip package)"""
        bcc_path = os.path.join(path, 'bcc')
        if not os.path.exists(bcc_path):
            return False
        try:
            init_file = os.path.join(bcc_path, '__init__.py')
            if os.path.exists(init_file):
                # Skip if it's the wrong 'bcc' package (Will Sheffler's)
                if os.path.getsize(init_file) < 300:
                    with open(init_file, 'r') as f:
                        if 'willsheffler' in f.read().lower():
                            return False
            
            # Check for compiled extensions or other real BCC indicators
            contents = os.listdir(bcc_path)
            has_real_bcc = any(f.endswith('.so') for f in contents) or 'libbcc.py' in contents
            return has_real_bcc or (os.path.exists(init_file) and os.path.getsize(init_file) > 500)
        except:
            return False
    
    # Try each path, but only keep the one that works in sys.path
    # This avoids polluting sys.path with Python 3.6 packages that
    # conflict with the runtime's modules (e.g., cffi version mismatch)
    for path in BCC_PATHS:
        if not os.path.exists(path) or path in sys.path:
            continue
        
        if not _is_real_bcc(path):
            continue
        
        # Temporarily add path and try import
        sys.path.insert(0, path)
        try:
            from bcc import BPF as _BPF
            # Success! Remove path immediately to prevent cffi version conflicts
            # BCC is already imported into memory, so we don't need the path anymore
            sys.path.remove(path)
            return _BPF, None
        except ImportError:
            # Failed, remove path and try next
            sys.path.remove(path)
            continue
    
    return None, "BCC not installed"


# Perform the isolated BCC import
try:
    BPF, _bcc_error = _import_bcc()
    if BPF is not None:
        logger.debug("BCC imported successfully")
    else:
        EBPF_IMPORT_ERROR = f"BCC not installed: {_bcc_error}"
        logger.debug(f"BCC import failed: {_bcc_error}")
except AttributeError as e:
    BPF = None
    EBPF_IMPORT_ERROR = f"BCC version mismatch with system libraries: {e}"
    logger.warning(f"BCC import failed due to version mismatch: {e}")
except Exception as e:
    BPF = None
    EBPF_IMPORT_ERROR = f"BCC import error: {e}"
    logger.warning(f"Unexpected BCC import error: {e}")

# Kernel socket filter attached to the capture socket. Only UDP packets for the
# monitored ports (and non-first IP fragments) are delivered to userspace.
# Uses load_half/load_byte, which the verifier accepts on RHEL 8 (4.18) kernels
# where direct packet access via cursor_advance is rejected.
SIMPLE_SOCKET_FILTER = """
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/udp.h>
#include <uapi/linux/in.h>

// Port table for filtering
BPF_HASH(ports, u16, u8, 16);

int packet_filter(struct __sk_buff *skb) {
    // Use load_half/load_byte for SOCKET_FILTER compatibility
    // These work on all kernel versions unlike direct packet access
    
    // Check EtherType at offset 12 (2 bytes)
    // load_half/load_byte use BPF_LD_ABS, which already returns host byte order,
    // so values are compared without htons()/ntohs().
    u16 eth_proto = load_half(skb, offsetof(struct ethhdr, h_proto));
    if (eth_proto != ETH_P_IP)
        return 0;
    
    // Check IP protocol at offset 14 (ethernet) + 9 (protocol field in IP header)
    u8 ip_proto = load_byte(skb, ETH_HLEN + offsetof(struct iphdr, protocol));
    if (ip_proto != IPPROTO_UDP)
        return 0;

    // Check for non-first IP fragments before attempting to read the UDP header.
    // The frag_off field is 2 bytes at IP header offset 6.
    // Network byte order layout of frag_off:
    //   byte[0] bits 7-5: [Reserved][DF][MF]
    //   byte[0] bits 4-0 + byte[1] bits 7-0: fragment offset (in 8-byte units)
    // A non-first fragment has fragment offset > 0.
    u8 frag_byte0 = load_byte(skb, ETH_HLEN + 6);
    u8 frag_byte1 = load_byte(skb, ETH_HLEN + 7);
    if ((frag_byte0 & 0x1F) != 0 || frag_byte1 != 0) {
        // Non-first UDP fragment: no UDP header present at this position.
        // Pass the raw bytes to userspace so Python can reassemble the datagram.
        return skb->len;
    }

    // Get IP header length (IHL is lower 4 bits of first byte)
    u8 ip_verihl = load_byte(skb, ETH_HLEN);
    u8 ip_hlen = (ip_verihl & 0x0F) * 4;

    // Get UDP destination port at offset: ethernet + IP header + 2 (dest port offset in UDP)
    u16 dport = load_half(skb, ETH_HLEN + ip_hlen + offsetof(struct udphdr, dest));
    
    // Check if destination port matches our filter
    u8 *found = ports.lookup(&dport);
    if (!found)
        return 0;
    
    // Return full packet length to accept
    return skb->len;
}
"""

# Packet queue for communication with existing TrapNinja processing logic
packet_queue = None

# Stop event for graceful shutdown
stop_event = None

# Retained for the metrics API. The perf-buffer side channel was removed
# (it never carried packet data), so this stays 0; the data-path drop counter
# is get_ebpf_raw_socket_drops().
_ebpf_lost_samples: int = 0


def get_ebpf_lost_samples() -> int:
    """Return the cumulative number of kernel-reported lost perf-buffer samples."""
    return _ebpf_lost_samples


# Reference to the currently active AF_PACKET raw capture socket, set by
# _init_raw_capture() and cleared by stop(). get_ebpf_raw_socket_drops()
# polls this socket for kernel-level drop statistics.
#
# Only one MinimalTrapCapture instance is expected to be active per
# process (dynamic reconfiguration is not implemented — see
# update_ebpf_config()), so a single module-level reference is sufficient;
# this mirrors the simplicity of _ebpf_lost_samples rather than building a
# registry for a case that doesn't occur in this codebase.
_active_raw_socket: Optional[socket.socket] = None

# getsockopt(SOL_PACKET, PACKET_STATISTICS) resets the kernel's internal
# counters on every read (see `man 7 packet`), so this process must keep
# its own running total rather than reporting the raw read each time.
_raw_socket_drops_lock = threading.Lock()
_raw_socket_drops_cumulative = 0


def get_ebpf_raw_socket_drops() -> int:
    """
    Return cumulative AF_PACKET-level drops on the raw capture socket.

    This is the actual data-path drop counter for eBPF/raw-capture mode —
    distinct from get_ebpf_lost_samples(), which counts lost perf-buffer
    *notifications* on a parallel channel that does not itself queue
    packets (see _process_event()). A drop reported here means the kernel
    discarded a packet before _raw_capture_loop() ever saw it; a lost
    sample from get_ebpf_lost_samples() means the eBPF perf-buffer
    notification for some packet was dropped, which does not necessarily
    mean that packet was also lost by the raw socket.

    Call this only from the background metrics path, never per-packet —
    it makes a getsockopt syscall and the kernel resets its own counters
    on every call. Never raises; returns the last known cumulative total
    (0 if none yet) on any failure or if no capture is currently active.
    """
    global _raw_socket_drops_cumulative
    sock = _active_raw_socket
    if sock is None:
        return _raw_socket_drops_cumulative
    try:
        raw = sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, struct.calcsize('=II'))
        _tp_packets, tp_drops = struct.unpack('=II', raw)
        with _raw_socket_drops_lock:
            _raw_socket_drops_cumulative += tp_drops
            return _raw_socket_drops_cumulative
    except (OSError, AttributeError, struct.error) as e:
        logger.debug(f"Could not read AF_PACKET statistics: {e}")
        return _raw_socket_drops_cumulative


class MinimalTrapCapture:
    """Minimal eBPF-based SNMP trap capture with fallback mechanisms"""

    def __init__(self, interface, listen_ports, queue_ref, stop_event_ref,
                 fragment_buffer=None):
        """
        Initialize the eBPF trap capture

        Args:
            interface (str): Network interface to capture on
            listen_ports (list): List of UDP ports to listen for traps
            queue_ref (queue.Queue): Reference to the packet processing queue
            stop_event_ref (threading.Event): Reference to the stop event
            fragment_buffer: Optional FragmentReassemblyBuffer instance for
                reassembling fragmented SNMP traps (>1472 bytes)
        """
        self.interface = interface
        self.listen_ports = listen_ports
        self.bpf = None
        self._bpf_fn = None
        # True only when the loaded filter is attached to self.raw_socket
        self.kernel_filter_attached = False

        # Fragment reassembly buffer (None = reassembly disabled)
        self.fragment_buffer = fragment_buffer

        # Store references to existing structures
        global packet_queue, stop_event
        packet_queue = queue_ref
        stop_event = stop_event_ref

        # For capturing raw packets as fallback
        self.raw_socket = None
        self.capture_thread = None

        logger.debug(f"MinimalTrapCapture initialized with interface={interface}, ports={listen_ports}")

    def _init_raw_capture(self):
        """
        Create the AF_PACKET capture socket, attach the kernel filter when one
        is loaded, and start the capture thread.

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            self.raw_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
            self.raw_socket.setblocking(0)

            # Attach before bind so the filter is in place as early as possible.
            self.kernel_filter_attached = self._attach_kernel_filter(self.raw_socket)

            try:
                self.raw_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, CAPTURE_RCVBUF_BYTES)
            except OSError as e:
                logger.warning(f"Could not set capture receive buffer: {e}")
            logger.info(
                "Capture socket receive buffer: "
                f"{self.raw_socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)} bytes "
                "(raise net.core.rmem_max for bursts)"
            )

            if self.interface != "any" and self.interface != "all":
                self.raw_socket.bind((self.interface, 0))

            # Make this socket pollable by get_ebpf_raw_socket_drops()
            global _active_raw_socket
            _active_raw_socket = self.raw_socket

            logger.info(f"Raw packet capture initialized on interface {self.interface}")

            self.capture_thread = threading.Thread(target=self._raw_capture_loop, daemon=True)
            self.capture_thread.start()

            return True
        except Exception as e:
            logger.error(f"Failed to initialize raw capture: {e}")
            return False

    def _raw_capture_loop(self):
        """Raw packet capture loop as fallback if eBPF fails"""
        logger.info("Starting raw packet capture loop")

        # Import required modules for packet parsing
        import select
        import struct

        # Import queue stats from network module for consistent drop tracking
        try:
            from .network import _queue_stats
            use_network_stats = True
        except ImportError:
            use_network_stats = False
            logger.warning("Could not import network stats - drops may not be recorded")

        # Lazy-import fragment helpers only when needed (avoids startup cost when disabled)
        fragment_helper_available = False
        parse_ip_header_fn = None
        if self.fragment_buffer is not None:
            try:
                from .core.fragmentation import parse_ip_header as _parse_ip_header
                parse_ip_header_fn = _parse_ip_header
                fragment_helper_available = True
                logger.info("eBPF capture: IP fragment reassembly ENABLED")
            except ImportError:
                logger.warning(
                    "eBPF capture: fragment_buffer provided but core.fragmentation "
                    "not importable — fragment reassembly disabled"
                )

        def _queue_packet(src_ip, dst_port, payload):
            """Queue a parsed packet dict for the processing workers."""
            packet_data = {
                'src_ip': src_ip,
                'dst_port': dst_port,
                'payload': payload,
                '_capture_ts': time.monotonic(),
            }
            try:
                packet_queue.put_nowait(packet_data)
                if use_network_stats:
                    _queue_stats.record_queued()
                logger.debug(
                    f"Raw capture: queued packet from {src_ip} to port {dst_port}, "
                    f"{len(payload)} bytes"
                )
            except queue.Full:
                if use_network_stats:
                    _queue_stats.record_dropped()
                else:
                    logger.warning("Packet queue full, dropping packet")

        try:
            while not stop_event.is_set():
                # Use select to wait for data with timeout
                readable, _, _ = select.select([self.raw_socket], [], [], 0.5)

                if not readable:
                    continue

                # Receive packet (65535 bytes covers any jumbo frame or fragment chain)
                packet, addr = self.raw_socket.recvfrom(65535)

                # Ignore frames this host transmitted (our own forwards).
                # Direction, not source port, so traps relayed by another
                # TrapNinja instance (sport 10162) are still captured.
                if addr[2] == _PACKET_OUTGOING:
                    continue

                # Skip if too short for Ethernet + minimal IP header
                if len(packet) < 34:  # 14 Ethernet + 20 IP
                    continue

                # Parse IP header (20 bytes starting after 14-byte Ethernet header)
                ip_header = packet[14:34]
                # Format: version_ihl, dscp, tot_len, ip_id, frag_off, ttl, proto,
                #         checksum, src_ip, dst_ip
                iph = struct.unpack('!BBHHHBBH4s4s', ip_header[:20])

                # Check if UDP (protocol = 17)
                if iph[6] != 17:
                    continue

                src_ip = socket.inet_ntoa(iph[8])

                # --- Fragment detection ---
                # iph[4] is the 16-bit flags+frag_offset field (network byte order,
                # already converted to host order by struct.unpack with '!')
                frag_field = iph[4]
                mf_flag = bool(frag_field & 0x2000)    # More Fragments bit
                frag_offset = frag_field & 0x1FFF       # Fragment offset (8-byte units)
                is_fragment = mf_flag or frag_offset > 0

                if is_fragment:
                    if not fragment_helper_available or self.fragment_buffer is None:
                        # Fragment reassembly not configured: log a warning so the
                        # operator knows traps may be lost (never silent).
                        logger.warning(
                            f"IP fragment received from {src_ip} (id={iph[3]}, "
                            f"offset={frag_offset}, MF={mf_flag}) but fragment "
                            "reassembly is disabled in eBPF mode. Large traps "
                            "(>1472 bytes) may be lost. Enable fragment_reassembly "
                            "in capture_config.json."
                        )
                        continue

                    # Feed fragment into the reassembly buffer.
                    # parse_ip_header expects raw bytes starting at the IP header
                    # (no Ethernet prefix), and returns an IPFragment with:
                    #   .data = everything after the IP header for this fragment
                    fragment = parse_ip_header_fn(packet[14:])
                    if fragment is None:
                        logger.debug(
                            f"Could not parse IP fragment from {src_ip}, skipping"
                        )
                        continue

                    reassembled = self.fragment_buffer.add_fragment(fragment)
                    if reassembled is None:
                        # Fragment stored; waiting for remaining pieces
                        continue

                    # Reassembly complete: reassembled = UDP header + SNMP payload
                    if len(reassembled) < 8:
                        logger.warning(
                            f"Reassembled datagram from {src_ip} is too short "
                            f"({len(reassembled)} bytes), discarding"
                        )
                        continue

                    dst_port = struct.unpack('!H', reassembled[2:4])[0]
                    if dst_port not in self.listen_ports:
                        continue

                    payload = reassembled[8:]  # Skip 8-byte UDP header
                    logger.debug(
                        f"eBPF: reassembled fragmented trap from {src_ip}, "
                        f"port={dst_port}, payload={len(payload)} bytes"
                    )
                    _queue_packet(src_ip, dst_port, payload)
                    continue

                # --- Complete (non-fragmented) packet ---
                ip_hlen = (iph[0] & 0x0F) * 4
                udp_start = 14 + ip_hlen

                if len(packet) < udp_start + 8:
                    continue

                udph = struct.unpack('!HHHH', packet[udp_start:udp_start + 8])
                src_port = udph[0]
                dst_port = udph[1]

                if dst_port not in self.listen_ports:
                    continue

                payload_start = udp_start + 8
                payload = packet[payload_start:]

                _queue_packet(src_ip, dst_port, payload)

        except Exception as e:
            if not stop_event.is_set():
                logger.error(f"Error in raw packet capture loop: {e}")

        logger.info("Raw packet capture loop stopped")

    def _init_bpf_program(self):
        """
        Compile and load the kernel socket filter.

        The filter is attached to the capture socket by _init_raw_capture(),
        so loading here only produces the program handle (self._bpf_fn).

        Returns:
            bool: True if the filter program is loaded and ready to attach.
        """
        if BPF is None:
            logger.warning("BPF class not available, cannot initialize eBPF")
            if EBPF_IMPORT_ERROR:
                logger.debug(f"BPF import error: {EBPF_IMPORT_ERROR}")
            return False

        if self._try_load_bpf_program(SIMPLE_SOCKET_FILTER):
            return True

        logger.warning("BPF socket filter failed to load")
        return False

    def _try_load_bpf_program(self, program_text):
        """
        Compile the filter, populate the ports map and load it as a SOCKET_FILTER.

        Args:
            program_text: BPF C program source

        Returns:
            bool: True if successful
        """
        try:
            self.bpf = BPF(text=program_text)
            logger.info("BPF program compiled successfully")

            ports_table = self.bpf.get_table("ports")
            for port in self.listen_ports:
                if isinstance(port, int) and 1 <= port <= 65535:
                    ports_table[ct.c_uint16(port)] = ct.c_uint8(1)
            logger.info(f"Monitoring ports added to eBPF hash table: {self.listen_ports}")

            self._bpf_fn = self.bpf.load_func("packet_filter", BPF.SOCKET_FILTER)
            if not hasattr(self._bpf_fn, 'fd'):
                logger.warning("BPF function has no file descriptor; cannot attach")
                self._bpf_fn = None
                return False
            logger.info(f"Loaded BPF socket filter, fd={self._bpf_fn.fd}")
            return True
        except Exception as e:
            logger.error(f"Error initializing BPF program: {e}")
            self._bpf_fn = None
            return False

    def _attach_kernel_filter(self, sock):
        """
        Attach the loaded filter to the capture socket.

        Args:
            sock: The AF_PACKET socket that trap packets are read from.

        Returns:
            bool: True if the kernel now pre-filters packets for this socket.
        """
        if self._bpf_fn is None:
            return False
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_BPF, self._bpf_fn.fd)
            return True
        except OSError as e:
            logger.warning(f"Could not attach BPF filter to capture socket: {e}")
            return False

    def update_ports(self, listen_ports):
        """
        Update the kernel port map so port changes take effect without a restart.

        Args:
            listen_ports: Complete list of UDP ports to monitor.
        """
        self.listen_ports = listen_ports
        if self.bpf is None or not self.kernel_filter_attached:
            return
        ports_table = self.bpf.get_table("ports")
        wanted = {p for p in listen_ports if isinstance(p, int) and 1 <= p <= 65535}
        for key in list(ports_table.keys()):
            if key.value not in wanted:
                del ports_table[key]
        for port in wanted:
            ports_table[ct.c_uint16(port)] = ct.c_uint8(1)
        logger.info(f"eBPF kernel filter ports updated: {sorted(wanted)}")

    def start(self):
        """
        Start the packet capture.

        Loads the kernel socket filter and attaches it to the capture socket.
        If that is not possible, capture continues unfiltered in userspace.

        Returns:
            bool: True if capture started (see kernel_filter_attached for mode).
        """
        global _active_capture
        logger.info("Starting trapninja packet capture with eBPF acceleration")

        if self._init_bpf_program():
            _active_capture = self
        else:
            logger.warning("eBPF kernel filter unavailable, falling back to raw packet capture")

        if not self._init_raw_capture():
            logger.error("Failed to start capture - raw socket could not be created")
            return False

        if self.kernel_filter_attached:
            logger.info(
                f"eBPF kernel filter attached to capture socket on {self.interface}; "
                "only monitored UDP ports are delivered to userspace"
            )
        else:
            logger.warning(
                "Raw packet capture running WITHOUT a kernel filter: every IP packet "
                "is read in userspace, which costs CPU under load"
            )
        return True

    def stop(self):
        """Stop packet capture"""
        logger.info("Stopping packet capture")

        # Stop raw socket if active
        if self.raw_socket:
            try:
                self.raw_socket.close()
                logger.info("Raw socket closed")
            except Exception as e:
                logger.error(f"Error closing raw socket: {e}")
            finally:
                global _active_raw_socket
                if _active_raw_socket is self.raw_socket:
                    _active_raw_socket = None

        # Clean up BPF resources
        global _active_capture
        if _active_capture is self:
            _active_capture = None
        if self.bpf:
            # BPF resources are cleaned up automatically
            logger.info("BPF resources released")

        logger.info("Packet capture stopped")
        return True


# Function to check if eBPF is supported on this system
def is_ebpf_supported():
    """
    Check if eBPF is supported on this system

    Returns:
        bool: True if supported, False otherwise
    """
    # Check if BPF import failed
    if BPF is None:
        if EBPF_IMPORT_ERROR:
            logger.warning(f"eBPF not supported: {EBPF_IMPORT_ERROR}")
        return False
    
    try:
        # Check kernel version (need 4.4+ for basic eBPF support)
        import platform
        kernel_version = platform.release().split("-")[0]
        major, minor = map(int, kernel_version.split(".")[:2])

        if major < 4 or (major == 4 and minor < 4):
            logger.warning(f"Kernel {kernel_version} may not fully support eBPF (4.4+ recommended)")
            return False

        # Check if BCC is available and can load a minimal program
        try:
            test_bpf = BPF(text="""
            int dummy(void *ctx) {
                return 0;
            }
            """)

            # Clean up test BPF program
            del test_bpf
            logger.debug("BPF test program compiled successfully")
        except Exception as e:
            logger.warning(f"BPF test compilation failed: {e}")
            return False

        # Check if we have required permissions
        if os.geteuid() != 0:
            logger.warning("eBPF requires root privileges to load programs")
            return False

        logger.debug("eBPF appears to be supported on this system")
        return True
    except Exception as e:
        logger.warning(f"eBPF support check failed: {e}")
        return False


# Function to check if required packages are installed
def check_ebpf_dependencies():
    """
    Check if required eBPF dependencies are installed

    Returns:
        bool: True if all dependencies are met, False otherwise
    """
    # Check if BPF import failed
    if BPF is None:
        if EBPF_IMPORT_ERROR:
            logger.debug(f"eBPF dependencies not met: {EBPF_IMPORT_ERROR}")
        return False
    
    try:
        # Try to import required modules
        import bcc
        logger.info(f"BCC version: {bcc.__version__}")
        return True
    except ImportError as e:
        logger.error(f"Required eBPF dependency missing: {e}")
        return False


# Create a compatible capture instance
def create_capture(interface, listen_ports, queue_ref, stop_event_ref,
                   fragment_buffer=None):
    """
    Create a capture instance, either eBPF or traditional

    Args:
        interface (str): Network interface to capture on
        listen_ports (list): List of UDP ports to listen for traps
        queue_ref (queue.Queue): Reference to the packet processing queue
        stop_event_ref (threading.Event): Reference to the stop event
        fragment_buffer: Optional FragmentReassemblyBuffer for reassembling
            fragmented SNMP traps arriving in eBPF mode

    Returns:
        object: Capture instance
    """
    return MinimalTrapCapture(interface, listen_ports, queue_ref, stop_event_ref,
                              fragment_buffer=fragment_buffer)


# SnmpTrapCapture is the same as MinimalTrapCapture for backward compatibility
SnmpTrapCapture = MinimalTrapCapture


# Function to update eBPF configuration
def update_ebpf_config(listen_ports):
    """Push a changed port list into the running capture and its kernel filter."""
    logger.info(f"eBPF config update requested for ports: {listen_ports}")
    capture = _active_capture
    if capture is None:
        logger.warning("No active eBPF capture; port change applies on next start")
        return
    capture.update_ports(list(listen_ports))


# Forwarding function
def forward_packet_ebpf(source_ip, payload, destinations_list):
    """Forward packet using the original implementation"""
    from .network import forward_packet as original_forward_packet
    original_forward_packet(source_ip, payload, destinations_list)