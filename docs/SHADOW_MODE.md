# TrapNinja Shadow/Parallel Mode Guide

## Overview

Shadow and parallel modes let TrapNinja capture traffic alongside an existing
SNMP trap receiver for testing and validation. Review forwarding behavior
carefully before enabling mirror or parallel mode.

## Container Deployment

The production host wrapper does not start a separate foreground daemon or
accept mode options on `daemon start/restart`. Set the mode in deployment
inventory and recreate the managed container on an approved test/standby node:

```yaml
trapninja_daemon_args: "--shadow-mode"
```

For mirror mode use `--mirror-mode`; for sniff coexistence without disabling
forwarding use `--parallel`. These modes share the host network namespace.
Mirror/parallel operation can duplicate alarms when another receiver also
forwards; require approved destinations and a controlled test window.

Follow the running process with:

```bash
sudo journalctl -u trapninja.service -f
trapninja daemon status
trapninja shadow status
```

Log paths must be writable inside a host mount, such as
`/var/log/trapninja/shadow_traps.log`. Do not start a second daemon inside the
running container. The direct foreground/background examples in the remaining
sections apply only to development or legacy host installations.
See [CONTAINER.md](CONTAINER.md#cli-access).

## How It Works

Traditional SNMP trap receivers bind to UDP port 162, preventing other applications from receiving traps on the same port. Sniff capture uses Scapy/libpcap and does not bind the UDP trap port. Socket
capture binds the port and therefore cannot share it with another receiver.
Capture mode depends on daemon options and runtime configuration.

| Capture Mode | Port Binding | Parallel Operation | Method |
|--------------|--------------|-------------------|--------|
| `socket`     | YES (exclusive) | ❌ No | UDP socket.bind() |
| `sniff`      | NO | ✅ Yes | libpcap raw capture |
| eBPF         | NO | Depends on capture setup | Kernel eBPF program |

## Operating Modes

### Shadow Mode (Observe Only)

Shadow mode captures and processes traps but **does NOT forward** them. Perfect for validating routing rules, counting traps, and testing your configuration before deployment.

```bash
# Run in shadow mode (observe only, no forwarding)
sudo trapninja --debug daemon foreground --shadow-mode
```

**Characteristics:**
- Uses sniff capture (libpcap)
- Can run alongside existing trap receivers
- Traps are counted and processed but NOT forwarded
- Full statistics collection
- Useful for testing routing rules

### Mirror Mode (Parallel Forwarding)

Mirror mode captures traps using sniff mode AND forwards them, running in parallel with your existing receiver. Both systems will receive and forward the same traps.

```bash
# Run in mirror mode (parallel capture and forward)
sudo trapninja --debug daemon foreground --mirror-mode
```

**Characteristics:**
- Uses sniff capture (libpcap)
- Can run alongside existing trap receivers  
- Both TrapNinja AND existing receiver forward traps
- Use for comparison testing
- **WARNING:** Destinations will receive duplicate traps!

### Parallel Capture Mode

Simply forces sniff capture mode without changing forwarding behavior. Use when you need TrapNinja to coexist with another receiver but still forward traps.

```bash
# Enable parallel capture
sudo trapninja daemon foreground --parallel
```

## Running Modes

### Direct Foreground Mode (Development / Legacy Host)

Run in foreground for testing and debugging:

```bash
# Shadow mode - observe only
sudo trapninja --debug daemon foreground --shadow-mode

# Mirror mode - parallel forwarding
sudo trapninja --debug daemon foreground --mirror-mode

# Parallel capture
sudo trapninja daemon foreground --parallel
```

### Direct Background Daemon Mode (Legacy Host)

On a legacy host installation only:

```bash
# Start daemon in shadow mode (observe only)
sudo trapninja daemon start --shadow-mode

# Start daemon in mirror mode (parallel capture and forward)
sudo trapninja daemon start --mirror-mode

# Start daemon with parallel capture
sudo trapninja daemon start --parallel

# Restart with shadow mode
sudo trapninja daemon restart --shadow-mode

# Check status
sudo trapninja daemon status

# Stop daemon
sudo trapninja daemon stop
```

## Command Line Options

| Option | Description |
|--------|-------------|
| `--shadow-mode` | Enable shadow mode (observe only, no forwarding) |
| `--mirror-mode` | Enable mirror mode (parallel capture and forward) |
| `--parallel` | Force sniff capture for coexistence |
| `--capture-mode MODE` | Force capture mode: `auto`, `sniff`, or `socket` |
| `--log-traps FILE` | Log all observed traps to file |

These mode options work with `daemon start`, `daemon restart`, and
`daemon foreground` in the direct CLI, not through the container lifecycle
wrapper. `--debug` is a root-level option and must appear before
`daemon`.

## Configuration and Runtime Limits

Select capture mode in `trapninja.json` with `capture_mode` or override it
with `--capture-mode auto|sniff|socket`. The `--parallel`, `--shadow-mode`,
and `--mirror-mode` flags request sniff capture.

Capture startup reads `<config-dir>/capture_config.json` for optional
`fragment_reassembly` settings such as `enabled`, `timeout_seconds`, and
`max_buffer_mb`. Older `mode`, `allow_parallel`, `buffer_size_mb`,
`batch_size`, and `worker_count` fields are not the runtime controls for
capture selection or worker sizing; use the supported CLI options and normal
runtime configuration instead.

When no daemon is running, `trapninja shadow status` displays fallback
configuration from `/opt/trapninja/config/shadow_config.json` and
`/opt/trapninja/config/capture_config.json`. These status files do not enable
daemon shadow mode. Select the operating mode with `daemon start`,
`daemon restart`, or `daemon foreground` on a direct host installation; use
deployment `trapninja_daemon_args` for a container.

## Common Use Cases

### 1. Testing Before Production Deployment

Run TrapNinja in shadow mode to verify it receives all expected traps and makes correct routing decisions:

```bash
# Terminal 1: Existing trap receiver (e.g., snmptrapd) is running

# Terminal 2: Run TrapNinja in shadow mode
sudo trapninja --debug daemon foreground --shadow-mode

# Watch the output to verify:
# - All expected sources are sending traps
# - OIDs are correctly identified  
# - Routing rules match expectations
# - No packets are being dropped
```

### 2. Comparing Statistics

Use shadow mode to collect parallel statistics:

```bash
# Run for a period to collect stats
sudo trapninja daemon foreground --shadow-mode --log-traps ./trapninja_test.log

# After testing, compare:
# - Total trap counts
# - Per-source counts
# - Per-OID counts
```

### 3. Validating Routing Rules

Test your routing configuration without affecting production:

```bash
# Configure routing rules in config files
# Then run in shadow mode to verify
sudo trapninja --debug daemon foreground --shadow-mode 2>&1 | grep -E "(FORWARD|BLOCK|REDIRECT)"
```

### 4. Performance Testing

Compare TrapNinja's performance with your current solution:

```bash
# Run in mirror mode
sudo trapninja --debug daemon foreground --mirror-mode

# Both systems forward traps - compare:
# - Processing latency
# - CPU usage
# - Memory usage
# - Packet loss (if any)
```

## CLI Commands

### Check Shadow Status

```bash
trapninja shadow status
```

### Export Shadow Statistics

```bash
trapninja shadow export
```

## Requirements

Sniff-based shadow/parallel capture requires appropriate packet-capture
privileges, Scapy/libpcap, and access to the configured interface. Scapy is
lazy-loaded and is not required for every capture mode.

## Notes

1. **Root Privileges Required**: Raw packet capture requires root privileges or appropriate capabilities.

2. **Interface Selection**: Make sure TrapNinja is configured to listen on the correct network interface.

3. **BPF Filters**: Capture filtering is based on configured SNMP trap ports;
   the exact filter depends on the selected capture path.

4. **No Interference**: Shadow mode will NOT interfere with your existing trap receiver - they operate completely independently.

5. **Statistics**: All standard TrapNinja statistics (per-IP, per-OID, etc.) work in shadow mode.

6. **Duplicate Traps**: In mirror mode, destinations will receive duplicate traps. Plan accordingly.

## Troubleshooting

### "Permission denied" errors

Run with sudo or configure appropriate capabilities:
```bash
sudo trapninja daemon foreground --shadow-mode
```

That example is for a direct host installation. For the container, inspect the
Quadlet capabilities, host mount ownership and SELinux denials instead;
sudo does not repair a missing container capability or mount label.

### No traps received

1. Verify interface name: `ip addr show`
2. Check BPF filter: Look for "BPF filter:" in debug output
3. Verify traffic exists: `tcpdump -i eth0 udp port 162`

### High CPU usage

The older `buffer_size_mb` and `worker_count` fields in the shadow/capture
status configuration are not runtime tuning controls. Worker count is chosen
by the runtime; review the configured capture mode and host capacity.

## Example Session

```bash
$ sudo trapninja --debug daemon foreground --shadow-mode
# Output is version- and configuration-dependent.
```

---

TrapNinja version: 0.13.4
