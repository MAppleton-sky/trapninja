# TrapNinja User Guide

**Version 0.13.4**

A high-performance SNMP trap forwarder for telecommunications environments.

At Sky, production TrapNinja feeds Comarch Fault Management: two Prod, two
Prod DR and two Stage servers. Network-element sources include BNGs alongside
Cisco ASR/NCS and Nokia 7750SR devices. Verify the configured destination
addresses/ports and receiver-side delivery for all six servers.

---

## Command Syntax

Use the installed TrapNinja entry point for operator commands:

```bash
trapninja <category> <command> [options]
```

Production runs in an Ansible-managed OCI image under rootful Podman/systemd
Quadlet. The host entry point executes CLI commands inside the container;
Python and dependencies are image-owned. Do not install packages with pip on
production servers. See [INSTALL.md](INSTALL.md) and
[CONTAINER.md](CONTAINER.md). New scripts and procedures should use the
hierarchical subcommand interface.

---

## Quick Start

### Starting the Service

```bash
# Start the systemd-managed container
trapninja daemon start

# Check status
trapninja daemon status

# Stop service
trapninja daemon stop
```

### Verify Operation

```bash
# Send a test trap
snmptrap -v 2c -c public localhost:162 "" .1.3.6.1.6.3.1.1.5.1

# Check current statistics
trapninja stats summary
```

Use a controlled test source and destination in staging or an approved window.
`snmptrap` is an external host/test-tool prerequisite, not an image dependency.
A localhost test may not traverse the configured capture interface; send through
the actual network path and verify receiver-side content/count. Statistics alone
do not establish destination delivery.

---

## Service Management

### Commands

| Command | Description |
|---------|-------------|
| `daemon start` | Start the systemd-managed container |
| `daemon stop` | Stop the systemd-managed container |
| `daemon restart` | Recreate the container through systemd |
| `daemon status` | Show service status and statistics |
| `daemon foreground` | Direct development/legacy CLI only; rejected by the production wrapper |
| `--debug daemon foreground` | Direct development/legacy debugging only |

The production wrapper rejects options on `daemon start/stop/restart`; select
mode/logging options in deployment inventory with `trapninja_daemon_args`.
Use `sudo journalctl -u trapninja.service -f` to follow the managed daemon.
PID 1 in status is normal inside a container.

### Shadow/Parallel Mode (Testing)

Run TrapNinja alongside an existing trap receiver for testing:

| Option | Description |
|--------|-------------|
| `--shadow-mode` | Observe traps without forwarding (safe testing) |
| `--mirror-mode` | Capture and forward in parallel (duplicates) |
| `--parallel` | Force sniff capture for coexistence |

```yaml
# Deployment inventory: observe only
trapninja_daemon_args: "--shadow-mode"
```

Deploy to the approved test/standby node and recreate its container. Mirror
mode uses `--mirror-mode` and can duplicate alarms; do not enable it against
live destinations without approval.

See [SHADOW_MODE.md](SHADOW_MODE.md) for detailed documentation.

### Service Status

```bash
trapninja daemon status
```

Key values to check:
- **Running**: Process is active
- **Traps received/forwarded**: Processing statistics
- **HA State**: PRIMARY (forwarding) or SECONDARY (standby)
- **Queue depth**: Current backlog (should be near 0 normally)

An active process does not prove successful capture or destination delivery.
Check actual eBPF/fallback startup logs and the
[deployment acceptance checks](CONTAINER.md#deployment-acceptance-checks).

### Log Files

| Log      | Location                           | Purpose                 |
|----------|------------------------------------|-------------------------|
| Main log | `/var/log/trapninja/trapninja.log` | Operations and errors   |
| Metrics  | `/opt/metrics/`                    | Prometheus/JSON metrics |

View recent logs:
```bash
tail -f /var/log/trapninja/trapninja.log
```

Configuration, logs, metrics and capture files are host-backed mounts.
Container `/run` and `/tmp`, in-memory queues and live counters reset on
recreation. CLI file arguments must name files visible inside the container;
host `/tmp` and the current working directory are not shared automatically.
See [filesystem boundaries](CONTAINER.md#filesystem-and-environment-boundaries).

---

## Filtering Traps

### Block by IP Address

Block traps from a noisy or unwanted source:

```bash
# Block an IP
trapninja filter block-ip 10.0.1.50

# Verify
trapninja filter list-blocked-ips

# Remove block
trapninja filter unblock-ip 10.0.1.50
```

### Block by OID

Block specific trap types (e.g., temperature warnings):

```bash
# Block specific OID
trapninja filter block-oid 1.3.6.1.4.1.8072.2.3.0.1

# Block OID prefix (blocks all matching)
trapninja filter block-oid 1.3.6.1.4.1.8072

# List blocked OIDs
trapninja filter list-blocked-oids

# Remove block
trapninja filter unblock-oid 1.3.6.1.4.1.8072.2.3.0.1
```

### Configuration Reload

Filter files are checked on the configured reload interval
(`config_check_interval`, 60 seconds by default). A CLI change is written
immediately, but the running service may take up to that interval to load it.
Manual JSON edits follow the same reload behavior.

---

## Trap Redirection

Redirection allows you to route specific traps to different destinations based on source IP or trap OID. This is useful for:

- Sending security-related traps to a Security Operations Center (SOC)
- Routing configuration change traps to a separate monitoring system
- Directing vendor-specific traps to configured Comarch destination groups

### How Redirection Works

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────────┐
│ Incoming    │     │ Check Redirect   │     │ Forward to:         │
│ Trap        │────▶│ Rules            │────▶│ - Default dest OR   │
│             │     │ (IP then OID)    │     │ - Redirect dest     │
└─────────────┘     └──────────────────┘     └─────────────────────┘
```

1. TrapNinja checks if the source IP matches a redirection rule
2. If no IP match, checks if the trap OID matches a redirection rule
3. If a match is found, the trap is sent to the redirect destination(s) instead of the default
4. If no match, the trap goes to the normal destination(s)

**Note:** Redirected traps are sent *instead of* the default destination, not in addition to it.

### Configuration Files

Redirection uses three JSON configuration files in the active configuration
directory (in production, `/etc/trapninja/`):

| File | Purpose |
|------|--------|
| `redirected_ips.json` | Map source IPs to destination tags |
| `redirected_oids.json` | Map trap OIDs to destination tags |
| `redirected_destinations.json` | Define destination groups by tag |

### Step 1: Define Destination Groups

Edit `redirected_destinations.json` in the active configuration directory to define where redirected traps should go:

```json
{
  "security": [
    ["10.234.50.10", 162],
    ["10.234.50.11", 162]
  ],
  "config-changes": [
    ["10.234.60.20", 162]
  ],
  "voice-noc": [
    ["10.234.70.30", 162],
    ["10.234.70.31", 162]
  ]
}
```

Each tag (e.g., "security") maps to a list of `["ip", port]` destinations.

### Step 2: Create IP-Based Redirections

Edit `redirected_ips.json` in the active configuration directory to redirect all traps from specific IPs:

```json
[
  ["10.100.1.50", "security"],
  ["10.100.1.51", "security"],
  ["10.200.5.100", "voice-noc"]
]
```

Format: `["source_ip", "destination_tag"]`

**Use case:** All traps from firewall 10.100.1.50 go to the security team.

### Step 3: Create OID-Based Redirections

Edit `redirected_oids.json` in the active configuration directory to redirect specific trap types:

```json
[
  ["1.3.6.1.4.1.9.9.43.2.0.1", "config-changes"],
  ["1.3.6.1.4.1.9.9.43.2.0.2", "config-changes"],
  ["1.3.6.1.6.3.1.1.5.5", "security"]
]
```

Format: `["trap_oid", "destination_tag"]`

**Common OIDs to redirect:**

| OID | Description | Suggested Tag |
|-----|-------------|---------------|
| `1.3.6.1.6.3.1.1.5.5` | Authentication Failure | security |
| `1.3.6.1.4.1.9.9.43.2.0.1` | Cisco Config Change | config-changes |
| `1.3.6.1.4.1.2636.4.1.1` | Juniper Chassis Alarm | critical |

### Priority: IP vs OID

If both an IP rule and OID rule could match:
- **IP rules are checked first**
- If the source IP matches a rule, that redirection is used
- OID rules are only checked if no IP rule matches

### Example: Complete Setup

**Scenario:** Route security traps to SOC, config changes to change management.

`redirected_destinations.json`:
```json
{
  "soc": [
    ["10.50.1.100", 162]
  ],
  "change-mgmt": [
    ["10.50.2.100", 162]
  ]
}
```

`redirected_ips.json`:
```json
[
  ["10.1.1.1", "soc"],
  ["10.1.1.2", "soc"]
]
```

`redirected_oids.json`:
```json
[
  ["1.3.6.1.6.3.1.1.5.5", "soc"],
  ["1.3.6.1.4.1.9.9.43.2.0.1", "change-mgmt"],
  ["1.3.6.1.4.1.9.9.43.2.0.2", "change-mgmt"]
]
```

### Verify Redirection

After editing config files, verify with statistics:

```bash
# Check overall redirected count
trapninja stats summary

# Look for "Redirected" in output
```

You can also check the log file:
```bash
grep -i redirect /var/log/trapninja/trapninja.log | tail -10
```

### Configuration Reload

Redirection configuration is checked on the configured reload interval
(`config_check_interval`, 60 seconds by default). Changes are loaded
automatically without restart.

To force an immediate reload, restart the service:
```bash
trapninja daemon restart
```

### Troubleshooting Redirection

**Traps not being redirected:**
1. Verify JSON syntax is valid: `python3 -m json.tool /etc/trapninja/redirected_ips.json`
2. Check that the destination tag exists in `redirected_destinations.json`
3. Verify IP/OID format is correct (no typos)
4. Check logs: `grep -i redirect /var/log/trapninja/trapninja.log`

**Traps going to wrong destination:**
1. Remember IP rules take priority over OID rules
2. Check for overlapping rules
3. Verify the tag names match exactly (case-sensitive)

---

## High Availability

TrapNinja supports Primary/Secondary clustering. Availability and failover
timing depend on the deployment and network; the CLI does not guarantee an
availability SLA.

HA transport requirements: when HA is enabled, `shared_secret` is mandatory
and must contain at least 32 UTF-8 bytes. Mutual TLS is enabled by default
(`tls_enabled: true`) and requires certificate, private-key, and CA paths.
TLS can be disabled explicitly, but the shared secret and authenticated
messages remain mandatory; unencrypted HA traffic should only use an isolated
management network. `trapninja ha configure` sets basic role/peer options but
does not provision the secret or TLS paths. Configure these in the HA
configuration before starting HA; see [HA.md](HA.md).

### HA Status

```bash
trapninja ha status
```

Output shows:
- **Configured Role**: What this node is configured as (primary/secondary)
- **Acting Role**: What it's currently doing (PRIMARY forwards, SECONDARY standby)
- **Peer Status**: Connection to partner node
- **Forwarding**: Whether actively forwarding traps

### Planned Maintenance (Controlled Failover)

To perform maintenance on the PRIMARY node:

**On the SECONDARY node:**
```bash
trapninja ha promote
```

**On the PRIMARY node:**
```bash
trapninja ha demote
```

Verify both nodes show expected states:
```bash
trapninja ha status
```

### Return to Normal After Maintenance

When maintenance is complete, reverse the process:

**On the original PRIMARY:**
```bash
trapninja ha promote
```

**On the original SECONDARY:**
```bash
trapninja ha demote
```

### Emergency Failover

If the PRIMARY fails, failover timing depends on the configured heartbeat
interval, timeout, failover delay, and peer connectivity. Do not treat a
specific time as a guarantee.

To force immediate failover:
```bash
trapninja ha force-failover
```

### HA Quick Reference

| Scenario | Action |
|----------|--------|
| Check status | `trapninja ha status` |
| Planned maintenance | `trapninja ha promote` on secondary, then `trapninja ha demote` on primary |
| Force failover | `trapninja ha force-failover` |
| Both nodes confused | `trapninja ha demote` on one node to break tie |

See [HA.md](HA.md) for detailed configuration.

---

## Statistics & Monitoring

### Quick Statistics Summary

```bash
trapninja stats summary
```

### Top Trap Sources

```bash
# Top 10 by volume (default)
trapninja stats top-ips

# Top 20 by current rate
trapninja stats top-ips --count 20 --sort rate

# Top blocked sources
trapninja stats top-ips --sort blocked
```

### Top OIDs (Trap Types)

```bash
# Top 10 by volume
trapninja stats top-oids

# By current rate
trapninja stats top-oids --sort rate
```

### Investigate Specific Source

```bash
trapninja stats ip 10.0.0.1
```

Shows:
- Total/forwarded/blocked counts
- Top OIDs from this source
- Rate information
- First/last seen times

### Investigate Specific OID

```bash
trapninja stats oid 1.3.6.1.4.1.9.9.41.2.0.1
```

Shows:
- Total/forwarded/blocked counts
- Top source IPs for this OID
- Rate information

### Destination Statistics

```bash
trapninja stats destinations
```

### Export Statistics

```bash
# JSON export
trapninja stats export -f json -o ./stats.json

# Prometheus format
trapninja stats export -f prometheus -o ./stats.prom
```

### Statistics Options Reference

| Option | Description |
|--------|-------------|
| `--count N` | Number of items to show (default: 10) |
| `--sort TYPE` | Sort by: `total`, `rate`, `peak`, `blocked`, `recent` |
| `-f`, `--format FMT` | Export format: `json`, `prometheus` |
| `-o PATH` | Export output file |
| `--json` | Global option (before `stats`); supported by stats handlers |

See [GRANULAR_STATS.md](GRANULAR_STATS.md) for all options.

---

## Trap Caching & Replay

TrapNinja caches traps in Redis for replay during monitoring outages.

### Check Cache Status

```bash
trapninja cache status
```

Shows:
- Redis connection status
- Number of cached entries per destination
- Cache time range

### Preview Cached Traps

```bash
# Query default destination, last 2 hours
trapninja cache query --destination default --from "-2h" --to now

# Specific time window
trapninja cache query --destination default --from "14:30" --to "15:45"

# Relative time
trapninja cache query --destination default --from "-2h" --to "-1h"
```

### Replay Traps

After a monitoring system outage, replay missed traps:

```bash
# Preview first (dry run)
trapninja cache replay --destination default \
    --from "14:30" --to "15:45" --dry-run

# Actual replay with rate limiting
trapninja cache replay --destination default \
    --from "14:30" --to "15:45" --rate-limit 1000

# Skip confirmation prompt
trapninja --yes cache replay --destination default \
    --from "14:30" --to "15:45"
```

### Clear Cache

```bash
# Clear specific destination
trapninja cache clear --destination default

# Clear all
trapninja --yes cache clear
```

See [CACHE.md](CACHE.md) for Redis setup and configuration.

---

## SNMPv3 Decryption

TrapNinja can decrypt SNMPv3 traps and forward them as SNMPv2c.

### Check SNMPv3 Status

```bash
trapninja snmpv3 status
```

### Add SNMPv3 User

Interactive mode (recommended - passwords not shown on screen):

```bash
trapninja snmpv3 add-user \
    --username myuser \
    --engine-id 80001f888056565656565656 \
    --auth-protocol SHA \
    --priv-protocol AES128
```

You'll be prompted to enter and confirm both passphrases:

```
Authentication passphrase for myuser: 
Confirm authentication passphrase: 
Privacy passphrase for myuser: 
Confirm privacy passphrase: 
✓ Added user myuser for engine 80001f888056565656565656
```

For scripted deployments, passphrases can be provided directly:

```bash
trapninja snmpv3 add-user \
    --username myuser \
    --engine-id 80001f888056565656565656 \
    --auth-protocol SHA \
    --auth-passphrase "MyAuthPassword123" \
    --priv-protocol AES128 \
    --priv-passphrase "MyPrivPassword456"
```

**Note:** Passphrases must be at least 8 characters.

### List Configured Users

```bash
trapninja snmpv3 list-users
```

### Remove User

```bash
trapninja --yes snmpv3 remove-user \
    --engine-id 80001f888056565656565656 \
    --username myuser
```

See [SNMPV3_CREDENTIALS.md](SNMPV3_CREDENTIALS.md) for complete documentation including supported protocols, Engine ID formats, vendor-specific examples, and troubleshooting.

---

## Configuration Files

The active configuration directory is selected by `TRAPNINJA_CONFIG`; absent
that variable, production deployments use `/etc/trapninja/`. Development
fallbacks may use a repository-local `config/` directory.

| File | Purpose |
|------|---------|
| `trapninja.json` | Main config (interface, bind_address, capture mode) |
| `destinations.json` | Default forwarding destinations |
| `listen_ports.json` | UDP ports to listen on |
| `blocked_ips.json` | IPs to block (managed via CLI) |
| `blocked_traps.json` | OIDs to block (managed via CLI) |
| `redirected_ips.json` | IPs to redirect (edit manually) |
| `redirected_oids.json` | OIDs to redirect (edit manually) |
| `redirected_destinations.json` | Redirect destination groups |
| `ha_config.json` | High Availability settings |
| `cache_config.json` | Redis cache settings |
| `snmpv3_credentials.json` | Encrypted SNMPv3 credentials |

`stats_config.json` and `sync_config.json` are legacy filenames and are not
loaded as runtime settings. Granular statistics are initialized by the
running collector, and HA config synchronization uses built-in behavior.
`capture_config.json` is read for IP fragment-reassembly settings; it does not
replace `trapninja.json` or daemon CLI options for capture mode.

### Destinations

Edit `destinations.json` in the active configuration directory:
```json
[
  ["10.234.33.20", 162],
  ["10.234.33.21", 162]
]
```

Format: `["ip_address", port]`

The running daemon reloads this file periodically; check its logs to confirm
that updated destinations were loaded.

### Listen Ports

Edit `listen_ports.json` in the active configuration directory:
```json
[162, 6667]
```

The running daemon reloads this file periodically and restarts its UDP
listeners when the configured ports change.

---

## Troubleshooting

### Service Won't Start

```bash
# Check if port is in use
netstat -ulnp | grep 162

# Inspect the systemd-managed container and application logs
sudo journalctl -u trapninja.service --no-pager -l -n 100
```

### No Traps Received

```bash
# Verify traps are arriving
tcpdump -i any udp port 162 -c 5

# Check firewall
firewall-cmd --list-ports | grep 162
```

### No Traps Forwarded

```bash
# Check HA state (must be PRIMARY to forward)
trapninja ha status | grep Forwarding

# Check destinations configured
trapninja config destinations

# Check if source is blocked
trapninja filter list-blocked-ips
```

### High CPU Usage

```bash
# Check capture mode
trapninja daemon status | grep -i capture

# Inspect container resource usage without restarting
sudo podman stats --no-stream trapninja
```

### HA Issues

```bash
# Check TCP peer connectivity (default HA port is 60006)
nc -vz <peer_ip> 60006

# Check HA logs
grep "HA:" /var/log/trapninja/trapninja.log | tail -20
```

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for comprehensive diagnostics.

---

## Quick Reference Card

### Daily Operations

```bash
# Start/stop
trapninja daemon start
trapninja daemon stop
trapninja daemon restart
trapninja daemon status

# HA management
trapninja ha status
trapninja ha promote
trapninja ha demote

# Statistics
trapninja stats summary
trapninja stats top-ips
trapninja stats top-oids
trapninja stats destinations
```

### Filtering

```bash
# Block/unblock IPs
trapninja filter block-ip <ip>
trapninja filter unblock-ip <ip>
trapninja filter list-blocked-ips

# Block/unblock OIDs
trapninja filter block-oid <oid>
trapninja filter unblock-oid <oid>
trapninja filter list-blocked-oids
```

### Cache Operations

```bash
trapninja cache status
trapninja cache query --destination <dest> --from <time> --to <time>
trapninja cache replay --destination <dest> --from <time> --to <time>
```

### Help

```bash
trapninja --help
trapninja daemon --help
trapninja ha --help
trapninja cache --help
trapninja stats --help
trapninja filter --help
```

---

## Getting Help

- **Main Help**: `trapninja --help`
- **Category Help**: `trapninja <category> --help`
  - `trapninja daemon --help`
  - `trapninja ha --help`
  - `trapninja cache --help`
  - `trapninja stats --help`
  - `trapninja filter --help`
  - `trapninja snmpv3 --help`
- **Detailed docs**: See other files in the `docs/` directory

### Related Documentation

| Document | Contents |
|----------|----------|
| [CLI.md](CLI.md) | Full CLI reference with all subcommands |
| [HA.md](HA.md) | HA configuration and deployment |
| [CACHE.md](CACHE.md) | Redis cache setup |
| [METRICS.md](METRICS.md) | Prometheus metrics reference |
| [GRANULAR_STATS.md](GRANULAR_STATS.md) | Statistics system details |
| [SNMPV3_CREDENTIALS.md](SNMPV3_CREDENTIALS.md) | SNMPv3 user credentials and decryption |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Problem diagnosis |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System internals |

---

*TrapNinja v0.10.0*
