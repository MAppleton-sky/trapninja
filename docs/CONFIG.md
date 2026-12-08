# TrapNinja Configuration Guide

## Overview

TrapNinja uses JSON configuration files stored in the configuration directory. The configuration directory is determined in the following priority order:

1. `TRAPNINJA_CONFIG` environment variable (when it names an existing directory)
2. `/etc/trapninja` (standard system location)
3. `./config` (relative to source directory, for development)
4. `/opt/trapninja/config` (default installation location)

## Container Deployment

The Quadlet sets `TRAPNINJA_CONFIG=/etc/trapninja` and mounts host configuration
there read-write. Runtime JSON is not baked into the image. The CLI wrapper
uses this same mount, so rule/credential changes persist across recreation.
The external deployment seeds missing defaults but can render inventory-managed
destinations/HA configuration; coordinate that authority with CLI edits and HA
sync. See [runtime changes](CONTAINER.md#runtime-changes).

Configure metrics to a mounted writable path, normally `/opt/metrics`, and
match the host node_exporter textfile directory. Capture storage normally uses
`/var/lib/trapninja/captures`. HA certificate/key paths, replay profiles and
credential/input files must be visible inside the container with appropriate
permissions, not merely present at an arbitrary host path.

Select daemon shadow/mirror/parallel options through deployment
`trapninja_daemon_args`; lifecycle flags are rejected by the container wrapper.
Mode options and Quadlet/mount changes require recreation. File hot reload
does not imply every startup-only setting is dynamically applied.
The current image lacks the Redis Python client: setting cache `enabled` alone
does not enable a supported cache/replay deployment.

## Configuration Files

| File | Purpose |
|------|---------|
| `trapninja.json` | Main configuration (interface, bind address, capture mode) |
| `destinations.json` | Forward destinations |
| `listen_ports.json` | UDP ports to listen on |
| `blocked_ips.json` | Source IPs to block |
| `blocked_traps.json` | Trap OIDs to block |
| `redirected_ips.json` | IP-based redirection rules |
| `redirected_oids.json` | OID-based redirection rules |
| `redirected_destinations.json` | Redirection destination groups |
| `ha_config.json` | High availability settings |
| `cache_config.json` | Redis cache settings |
| `capture_config.json` | Fragment reassembly at startup; other fields are retained by capture compatibility helpers |
| `capture_sessions.json` | Active limits for explicitly started independent capture sessions; never enables capture on daemon startup |
| `metrics_config.json` | Metrics output directory, export interval and global labels |
| `diagnostics_config.json` | Pipeline timing diagnostics (restart required) |
| `shadow_config.json` | Compatibility template; daemon shadow/mirror mode is selected by CLI |
| `stats_config.json` | Legacy reference only; not read by daemon startup |
| `sync_config.json` | Legacy reference only; not read by current HA config sync |

### Shipped Defaults and Examples

Named recording uses `capture_sessions.json`, independently loaded by capture
commands from the selected config directory (including root `--config-dir`).
Missing files use defaults; invalid existing files fail the command. Defaults
are 14,400 seconds maximum, 1,073,741,824 pcap bytes and 2,147,483,648 free bytes
reserved on disk. Metadata is additional bounded overhead. An empty
`permitted_interfaces` list permits any concrete local interface; restrict it
for production. Capture and metrics directories must not overlap. See
[Phase 1 operating instructions](TRAP_CAPTURE.md#phase-1-implementation-0110).

`retention_days` defaults to `0` (keep indefinitely). Integers from 1 to 36,500
select expired completed recordings for the explicit `capture prune` command;
there is no background deletion. Preview first, then use `--apply --yes`.
Pins protect recordings; failed/interrupted evidence requires explicit deletion.
Imported recordings age from their local import timestamp. Import uses the
destination's `max_session_bytes` and `min_free_bytes`; larger source budgets
do not bypass local limits. Archive output paths are explicit command arguments,
not inferred from forwarding configuration. See [Phase 2 operations](TRAP_CAPTURE.md#phase-2-implementation-0120).

The source distribution includes defaults in `src/config/` and annotated
examples in `config.example/`. Both sets must be checked when updating settings.
They are not interchangeable deployment profiles: for example, the shipped HA
templates use port 60006, and cache
enablement differs. Review ports, addresses, destinations and feature enablement
before deploying; do not overwrite existing operator configuration blindly.

All HA templates expose `tls_enabled` (default `true`) and the certificate, key
and CA paths. HA remains disabled until configured. To temporarily use
unencrypted HA traffic, explicitly set `tls_enabled` to `false` on both peers;
a shared secret of at least 32 UTF-8 bytes, HMAC authentication and replay
protection remain mandatory. See [HA transport configuration](./HA.md#authenticated-ha-channel).

`metrics_config.json` in `src/config/` reflects runtime defaults, including an
empty set of global labels; the generic example demonstrates deployment-specific
labels and a custom output directory. Both diagnostics templates retain the
existing enabled pipeline-timing defaults.

**Legacy settings are not active controls.** Current startup constructs the
statistics collector directly instead of loading `stats_config.json`; use
`metrics_config.json` for export scheduling and labels. Current HA config sync
does not load `sync_config.json`, so its `enabled` field does not disable sync.
The shadow/capture compatibility loaders retain their own settings, but daemon
shadow/mirror mode is selected by CLI and capture mode by `trapninja.json` or CLI.
Only the `fragment_reassembly` section of `capture_config.json` is read by the
daemon capture initializer. These limitations are recorded in the templates;
this template refresh does not change runtime wiring.

---

## Main Configuration (trapninja.json)

The main configuration file controls core TrapNinja settings.

### Example

```json
{
  "interface": "eth0",
  "bind_address": "10.1.2.3",
  "capture_mode": "auto",
  "config_check_interval": 60
}
```

### Settings

#### interface

The network interface to capture SNMP traps on.

| Value | Description |
|-------|-------------|
| `"eth0"`, `"ens192"`, etc. | Specific interface name |
| `null` or omitted | Auto-detect (recommended) |

**Auto-detection priority:**
1. First non-loopback interface with an IP address
2. Common interface names (eth0, ens192, ens160, enp0s3, etc.)
3. First available non-loopback interface
4. Falls back to `eth0` if detection fails

**Environment variable override:** `TRAPNINJA_INTERFACE`

#### bind_address

The IP address to bind the SNMP trap listener to. This is a security setting (CWE-284) that restricts which network interface accepts incoming traps.

| Value | Description |
|-------|-------------|
| `"10.1.2.3"` | Specific IP address to bind to |
| `null` or omitted | Auto-detect from configured interface |

**Auto-detection behavior:**
1. If `bind_address` is set explicitly, use that IP
2. Otherwise, try to get the IP address of the configured `interface`
3. Fall back to `0.0.0.0` (all interfaces) with a warning if detection fails

**Security recommendation:** Always set an explicit `bind_address` in production environments to prevent trap reception on unintended network interfaces.

#### capture_mode

Packet capture method.

| Value | Description |
|-------|-------------|
| `"auto"` | Use eBPF if available, fall back to sniff (recommended) |
| `"sniff"` | Use Scapy sniff() with libpcap |
| `"socket"` | Use UDP socket listeners |

**Warning:** Never run both socket and sniff modes simultaneously - it causes packet duplication.

#### config_check_interval

How often (in seconds) to check for configuration file changes. Default: 60

---

## Deployment Examples

### Server with eth0 (default Linux)

```json
{
  "interface": "eth0",
  "bind_address": "10.1.2.3",
  "capture_mode": "auto"
}
```

### Server with ens192 (VMware)

```json
{
  "interface": "ens192",
  "bind_address": "192.168.1.100",
  "capture_mode": "auto"
}
```

### Auto-detect interface (recommended for portability)

```json
{
  "interface": null,
  "bind_address": null,
  "capture_mode": "auto"
}
```

Or simply omit the file entirely - TrapNinja will auto-detect.

### Using environment variable

```bash
# In systemd service file or shell
export TRAPNINJA_INTERFACE=ens192
```

---

## Destinations Configuration (destinations.json)

Defines where to forward SNMP traps.

### Format

```json
[
  ["192.168.1.100", 162],
  ["10.0.0.50", 1162],
  ["192.0.2.50", 162]
]
```

Use two-element arrays `[IPv4_address, integer_port]`. Although validation
accepts some additional representations, forwarding paths consume address/port
pairs; do not rely on object/string forms or hot-path DNS resolution.

---

## Listen Ports Configuration (listen_ports.json)

UDP ports to listen for incoming traps.

### Format

```json
[162, 1162]
```

Default: `[162]`

**Note:** Ports below 1024 require root privileges.
Port 10162 is TrapNinja's forwarding source port; own transmissions are excluded by direction (inbound-only capture), not by port. Do not use it as an example listener port.

---

## Blocked IPs Configuration (blocked_ips.json)

Source IP addresses or CIDR ranges to intentionally block (counted by statistics).

### Format

```json
[
  "10.0.0.1",
  "192.168.100.50",
  "172.16.0.0"
]
```

---

## Blocked Traps Configuration (blocked_traps.json)

Trap OIDs to intentionally block (counted by statistics).

### Format

```json
[
  "1.3.6.1.4.1.9.9.41.2.0.1",
  "1.3.6.1.6.3.1.1.5.3"
]
```

---

## Redirection Configuration

### redirected_ips.json

Map source IPs to destination tags.

```json
[
  ["10.0.1.100", "voice-team"],
  ["10.0.2.0/24", "core-network"]
]
```

### redirected_oids.json

Map trap OIDs to destination tags.

```json
[
  ["1.3.6.1.4.1.9.9.41.2.0.1", "security-team"],
  ["1.3.6.1.6.3.1.1.5", "operations"]
]
```

### redirected_destinations.json

Define destination groups for redirection tags.

```json
{
  "voice-team": [
    ["10.100.1.50", 162],
    ["10.100.1.51", 162]
  ],
  "security-team": [
    ["10.100.2.100", 1162]
  ],
  "core-network": [
    ["10.100.3.200", 162]
  ],
  "operations": [
    ["10.100.4.200", 162]
  ]
}
```

---

## CLI Configuration Commands

### Show current configuration

```bash
trapninja config show
trapninja config show --json
```

### Validate configuration

```bash
trapninja config validate
```

This command is a general preflight, not a complete transport/certificate test.
The current validator can report HA problems as warnings and does not fully
validate the mandatory shared secret or TLS files. HA cluster startup performs
additional fail-fast transport validation; see [HA.md](HA.md#authenticated-ha-channel).

---

## Best Practices

1. **Set explicit bind_address for security** - Always configure `bind_address` in production to restrict which interface accepts traps (CWE-284 mitigation).

2. **Use auto-detection for portability** - Set `"interface": null` to allow deployment across different server types without configuration changes.

3. **Use environment variables for deployment** - Set `TRAPNINJA_CONFIG` and `TRAPNINJA_INTERFACE` in your systemd service file for environment-specific settings.

4. **Validate before deploying** - Always run `trapninja config validate` after making changes.

5. **Keep HA nodes in sync** - Use config sync or shared configuration management (Ansible, etc.) to keep Primary and Secondary configurations aligned.
