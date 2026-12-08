# TrapNinja Capture File Replay

## Overview

The capture file replay feature allows you to replay packets from pcap/pcapng capture files through the TrapNinja processing pipeline. Packets are injected as if they arrived from the network, passing through parsing, filtering, routing, and forwarding.

**Intended audience:** Developers, QA engineers, NOC test environments

**IMPORTANT:** This is a development and testing tool. It is NOT intended for use on live production systems.

## Container Lab Execution

Replay must run on separately approved lab infrastructure. The production
wrapper executes in the running daemon's container and shares its configuration,
network namespace and PID-file safety gate; it is not an isolated replay
environment. A fresh container or absent PID file alone does not prove that
destinations are safe.

Inputs, profiles, credentials and report paths must exist inside approved
mounts with the required private permissions. Host `./traps.pcap` and host
`/tmp` are not automatically visible. Arbitrary host environment variables,
including `TRAPNINJA_REPLAY_ALLOW`, are not forwarded by the wrapper. Do not
bypass the live-daemon gate to qualify production containerisation.

Provision a separate lab execution environment with approved egress controls
and image dependencies. The standard wrapper requires a running container;
stopping the service does not turn it into a standalone lab replay launcher.
See [CONTAINER.md](CONTAINER.md#filesystem-and-environment-boundaries).

---

## Managed Named-Session Replay (0.13.0)

For retained device-test scenarios, use the integrated recording/catalogue flow
in [TRAP_CAPTURE.md](TRAP_CAPTURE.md#phase-3-implementation-0130):

```bash
trapninja replay session <session-id> --test-profile /etc/trapninja/replay-lab.json --dry-run
trapninja replay session <session-id> --test-profile /etc/trapninja/replay-lab.json --repeat 3
```

Use the **new local session UUID** after importing an archive to the lab.
Provision an owned mode-0600 profile from
[replay-lab.json](../config.example/replay-lab.json), replacing both destination
and allowlist entries with the approved lab receiver.

Unlike the existing file command described below, managed replay requires a
self-contained lab routing snapshot, checks every destination against an
explicit allowlist, runs shared pipeline methods in a dedicated process, and
never initializes live HA/cache/statistics. It caps input at 50 traps/second
and compresses idle gaps to one second by default. It supports bounded repeats,
cooperative cancellation, bounded fragment assembly and persistent private run
reports/metrics under `<capture-storage>/.replay-runs/<run-id>/`.
Dry runs verify/convert and evaluate routes without sends or timing waits.

V1/v2c payloads are preserved. V3 requires separately provisioned source
credentials at the profile's `credentials_file`, authenticates the captured
input, and uses existing **v3-to-v2c** conversion before normal routing.
It never falls back to original v3 bytes on failure and does not offer
`--regenerate-v3`. Fresh v3 output regeneration remains deferred.

Managed replay has **no safety bypass**. Use a separate lab host and infrastructure
egress controls; the daemon-PID gate is not proof that a host is non-production.
Send successes are UDP outcomes, not confirmation of NMS receipt or acceptance.
The remaining sections describe the unchanged **`replay run` file workflow**;
its weaker isolation and legacy regeneration behavior must not be confused
with managed session guarantees.

---

## ⚠ Production Safety Warning

**Replay injects packets into the same pipeline as live traps.**

When you replay a capture file:
- Injected packets ARE processed by filtering, routing, and forwarding
- On a system with live destinations configured, injected packets WILL be forwarded to real NMS/OSS systems
- SNMPv3 packets will go through the same decryption path as live traps

### Production Safety Gate

TrapNinja includes a safety gate that blocks replay on systems where a live daemon is running:

1. The safety gate checks the configured PID file (default:
   `/var/run/trapninja.pid`)
2. If the file contains a PID for a live process, replay is blocked. This is a
   process-existence check; it does not verify that the process is TrapNinja.
3. A warning banner is displayed with instructions to override

### Overriding the Safety Gate

If you understand the risks and need to replay on a system with a running daemon, use ONE of:

**CLI flag:**
```bash
trapninja replay run /path/to/traps.pcap --i-know-this-is-not-production
```

**Environment variable:**
```bash
TRAPNINJA_REPLAY_ALLOW=1 trapninja replay run /path/to/traps.pcap
```

---

## Capturing a Suitable Replay File

Use `tcpdump` to capture SNMP trap traffic:

```bash
# Capture all SNMP traps on port 162
sudo tcpdump -i eth0 -w ./traps.pcap udp port 162

# Capture from a specific source
sudo tcpdump -i eth0 -w ./traps.pcap udp port 162 and src host 10.0.0.1

# Capture on multiple ports
sudo tcpdump -i eth0 -w ./traps.pcap 'udp port 162 or udp port 1162'
```

**Notes:**
- Requires root or `CAP_NET_RAW` capability
- Both pcap and pcapng formats are supported
- Large captures may be several gigabytes — replay handles them efficiently via streaming

---

## Usage

### Basic replay (as-fast-as-possible)

Replay all packets from a capture file at maximum speed:

```bash
trapninja replay run /path/to/traps.pcap
```

### Replay honouring original timing

Replay packets with inter-packet delays matching the original capture:

```bash
trapninja replay run /path/to/traps.pcap --replay-realtime
```

**Note:** Only positive gaps **below five seconds** are slept; gaps of five
seconds or longer are skipped, not capped. For explicit gap compression or
original timing with a rate cap, use managed session replay.

The file command accepts `--replay-count N` (default 1; 0 repeats until interrupted).

### Dry run (parse and count, do not inject)

Parse the capture and show statistics without injecting packets:

```bash
trapninja replay run /path/to/traps.pcap --replay-dry-run
```

### Filter to a single source IP

Only replay packets from a specific source:

```bash
trapninja replay run /path/to/traps.pcap --replay-filter-src 10.0.0.1
```

### Write summary to JSON

Save replay statistics to a JSON file:

```bash
trapninja replay run /path/to/traps.pcap --replay-summary-json ./summary.json
```

Replay logs are written beside the normal log by default. Override the replay
log file with `--replay-log-file PATH`. Root-level `--log-file` and
`--pid-file` options, when used, must precede `replay`.

### SNMPv3 trap regeneration

Regenerate SNMPv3 traps with fresh security state using configured credentials:

```bash
trapninja replay run /path/to/v3-traps.pcap --regenerate-v3
```

See [SNMPv3 Trap Regeneration](#snmpv3-trap-regeneration) below for details.

### Override production safety gate

```bash
trapninja replay run /path/to/traps.pcap --i-know-this-is-not-production
```

---

## CLI Reference

| Option | Description | Default |
|--------|-------------|---------|
| `<capture-file>` | Path to pcap/pcapng capture file (required) | — |
| `--replay-realtime` | Honour inter-packet timestamps | Off |
| `--replay-filter-src IP` | Only replay packets from this source IP | None (all) |
| `--replay-dry-run` | Parse and count but do NOT inject | Off |
| `--replay-summary-json PATH` | Write summary to JSON file | None |
| `--replay-log-file PATH` | Write replay log to the given path | Beside the normal log |
| `--regenerate-v3` | Regenerate SNMPv3 traps with fresh security state | Off |
| `--i-know-this-is-not-production` | Bypass production safety gate | Off |

---

## Replay Metrics

During replay, metrics are written to an ephemeral Prometheus file:

**Default location:** `/var/log/trapninja/metrics/trapninja_replay.prom`.
The metrics directory is derived from the configured normal log file.

**Lifecycle:**
- Created when replay starts
- Updated every 10 seconds during replay
- **Deleted** when replay ends or the process exits

**Metrics:**
- `trapninja_replay_packets_read` — Total packets read from capture file
- `trapninja_replay_packets_injected` — Packets injected into pipeline
- `trapninja_replay_packets_skipped` — Packets skipped (non-SNMP port, filtered)
- `trapninja_replay_packets_failed` — Packets failed (queue full, etc.)

**Important:** The file engine's own counters are separate, but its downstream
workers use ordinary processing/statistics/cache paths and configured
destinations. Its ephemeral metric file is removed after replay, not all
possible downstream state. Use managed session replay for explicit downstream
isolation; do not run the file command on a production host.

---

## SNMP Version Support

The replay engine supports all SNMP versions:
- **v1** — Replayed transparently
- **v2c** — Replayed transparently
- **v3** — Replayed and processed through the existing SNMPv3 decryption path

Version detection is heuristic (BER/ASN.1 byte parsing) and used for the version counters in the summary. The actual SNMP processing uses the full pysnmp parser.

---

## SNMPv3 Trap Regeneration

The legacy file-only `--regenerate-v3` flag reconstructs SNMPv3 messages using
configured credentials. It is **not** the planned standards-qualified lab
test-identity mode: engine boots/time are simulated, persistent engine/nonce
state and distinct lab identities are not established, and regeneration
failure can fall back to forwarding the **original bytes**. Do not rely on it
to solve receiver freshness/authentication requirements. Prefer the managed
v3-to-v2c flow for the current supported session workflow.

The following describes the existing experimental file behavior, not a
production acceptance guarantee.

### How It Works

1. SNMPv3 packets are decrypted using credentials from
   `<config-dir>/snmpv3_credentials.json` (production default:
   `/etc/trapninja/snmpv3_credentials.json`)
2. Trap data is converted to a neutral internal representation (TrapEvent)
3. A reconstructed SNMPv3 packet uses the credential's engine identity,
   simulated boots/time, generated authentication and optional privacy.
   The original request ID can be reused.
4. v1/v2c packets pass through unchanged

### Requirements

- `pycryptodome` dependency available in the TrapNinja runtime
- Credentials configured in `<config-dir>/snmpv3_credentials.json`
- Matching engine ID and username for the traps being replayed

### Usage Examples

```bash
# Replay with SNMPv3 regeneration
trapninja replay run /path/to/v3-traps.pcap --regenerate-v3

# Combined with dry run to verify credentials work
trapninja replay run /path/to/v3-traps.pcap --regenerate-v3 --replay-dry-run

# Filter to specific source and regenerate
trapninja replay run /path/to/mixed.pcap --replay-filter-src 10.0.0.1 --regenerate-v3
```

### Adding Credentials for Replay

Before using `--regenerate-v3`, ensure credentials are configured:

```bash
# Extract engine ID from pcap (optional - use tshark)
tshark -r traps.pcap -T fields -e snmp.engineid | sort -u

# Add SNMPv3 user for the engine ID in your capture
trapninja snmpv3 add-user \
    --username testuser \
    --engine-id 80001f888056565656565656 \
    --auth-protocol SHA256 \
    --priv-protocol AES128

# Verify credentials
trapninja snmpv3 list-users
```

### Regeneration Metrics

When using `--regenerate-v3`, additional counters are tracked:

- `replay_v3_regenerated` — SNMPv3 traps successfully regenerated
- `replay_v3_regen_failed` — SNMPv3 traps that failed regeneration (missing credentials, crypto error)

These appear in the console output and JSON summary.

### Troubleshooting Regeneration

**"Cannot generate SNMPv3: pycryptodome not available"**

The container image includes pycryptodome at build time. Check the selected
image and its dependency freeze, not host Python; do not install packages with
pip on production servers. Replay remains lab-only. See [CONTAINER.md](CONTAINER.md)
and the separate development/recovery instructions in [INSTALL.md](INSTALL.md).

**"No credentials found for engine ID"**

The SNMPv3 traps use an engine ID not in your credential store. Add the user:
```bash
trapninja snmpv3 add-user --engine-id <engine-id-from-trap> ...
```

**"V3 regeneration failed" in output**

Check that credentials match the engine ID AND username in the trap, and that auth/priv protocols match what the original trap used.

---

## Troubleshooting

### "Queue full" warnings during replay

The packet queue is full and some packets are being dropped.

**Solutions:**
- Use `--replay-realtime` to slow down injection
- Check that the TrapNinja daemon is processing packets efficiently
- Consider running replay against a non-production instance

### "Safety gate blocked" with no daemon running

A stale PID file may exist from a previous daemon run.

**Solution:** Remove the stale PID file:
```bash
sudo rm /var/run/trapninja.pid
```

Only remove the PID file after verifying that its recorded process is no
longer running; the configured PID path may differ from the default.

### Packets counted as "skipped"

Packets are skipped if they:
- Don't have IP + UDP layers (e.g., ARP, ICMP)
- Have a destination port not in the configured `LISTEN_PORTS`
- Don't match the `--replay-filter-src` IP (if specified)

**Solution:** Verify the capture file contains UDP port 162 traffic:
```bash
tcpdump -r /path/to/traps.pcap -n 'udp port 162' | head
```

### "Scapy not available" error

Scapy is required for capture-file reading. In production, use the Ansible
deployment's preinstalled dependencies; do not run pip at runtime. See
[INSTALL.md](INSTALL.md).

---

## Architecture Notes

### Injection Point

Replay uses the same injection point as live capture methods:

```python
from .network import packet_queue

packet_queue.put_nowait({
    'src_ip': src_ip,        # str, e.g. '10.0.0.1'
    'dst_port': dst_port,    # int, e.g. 162
    'payload': payload,      # bytes, UDP payload only
    'pre_processed': False,
})
```

This ensures replayed packets go through the exact same processing pipeline as live traffic.

### Metric Isolation

Replay metrics are held in the `ReplayMetrics` dataclass and are NEVER merged with:
- `network._queue_stats`
- The shared stats module
- Production Prometheus `.prom` files

This ensures replay activity cannot contaminate production monitoring.

### Memory Efficiency

The replay engine uses Scapy's `PcapReader` for streaming iteration, so even multi-gigabyte capture files are processed with constant memory usage.
