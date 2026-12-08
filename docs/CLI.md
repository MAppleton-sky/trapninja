# TrapNinja CLI Reference

## Overview

TrapNinja provides a hierarchical **subcommand** interface. A hidden flat-flag
parser remains only for existing automation; this reference documents the
hierarchical interface, which is the form to use for all new commands and
scripts.

## Container CLI Contract

For an operator-oriented command/setting ownership matrix and a parallel-mode
rollout example, see [the User Guide](USER_GUIDE.md#where-to-run-commands-and-change-settings).

On containerised hosts, `/usr/local/bin/trapninja` is a wrapper around
`podman exec trapninja python -m trapninja.main`. It uses rootful Podman and
allocates a TTY only for interactive commands. `TRAPNINJA_CONTAINER` and
`TRAPNINJA_UNIT` select non-default container/service names.

| Command | Container deployment behavior |
|---|---|
| `daemon start`, `stop`, `restart` without options | Calls the corresponding systemd operation |
| Lifecycle commands with mode/logging options | Rejected; set `trapninja_daemon_args` in deployment inventory |
| `daemon foreground` | Rejected; the foreground daemon already owns PID 1 |
| `daemon status`, stats/config/filter/HA commands | Executes inside the running container |
| `capture start` | Foreground exec session; stop from another terminal and finalize before recreation |
| `cache` / `failover` commands | Redis client is not in the current image; require a separately qualified image profile |

Use `sudo journalctl -u trapninja.service -f` and the mounted application logs
for daemon output. PID 1 in daemon status is expected. Commands needing the
control socket require a running container.

All input/output paths are container paths. Host working-directory files and
host `/tmp` are not automatically shared; use approved mounted storage for
imports, exports and diagnostics. Arbitrary host environment variables are
not automatically forwarded by the wrapper. See
[filesystem boundaries](CONTAINER.md#filesystem-and-environment-boundaries).

The daemon mode/foreground examples below describe the direct Python CLI on
a development or legacy host installation, not supported wrapper invocations.
Production modes must be set at deployment time; never start a second daemon
inside the live container. Replay examples are lab-only and still subject to
their safety gates.

## Quick Start

```bash
# Get help on all commands
trapninja --help

# Get help for a specific category
trapninja config --help
trapninja daemon --help
trapninja replay --help

# Common operations
trapninja daemon start              # Start the service
trapninja daemon status             # Check service status
trapninja filter block-ip 10.0.0.1  # Block an IP address
trapninja ha status                 # Check HA status
trapninja stats summary             # View statistics
# Lab/direct CLI only; file must be visible to the executing process
trapninja replay run ./traps.pcap --replay-dry-run
```

## Command Categories

| Category  | Description |
|-----------|-------------|
| `daemon`  | Service control (start, stop, restart, status) |
| `config`  | View configuration, rules, destinations, and validate |
| `filter`  | IP and OID blocking/redirection |
| `ha`      | High Availability configuration |
| `snmpv3`  | SNMPv3 credential management |
| `cache`   | Trap caching and replay |
| `stats`   | Granular statistics and monitoring |
| `metrics` | Prometheus metrics display and configuration |
| `shadow`  | Shadow/mirror mode for testing |
| `failover`| Failover gap detection and replay |
| `sync`    | Configuration synchronization (HA) |
| `replay`  | Development/test capture-file replay |
| `capture` | Independent named passive recording (foreground) |

## Capture Session Commands

```bash
trapninja capture start --name router-link-test --source 192.0.2.10 \
  --source 198.51.100.0/28 --interface eth0 --ports 162,1162 --duration 4h
trapninja capture list
```

`capture start` holds the terminal and prints its generated session ID to
stderr. Use Ctrl-C, or `trapninja capture stop <session-id>` in another terminal
under the same OS identity. Poll `trapninja capture status <session-id>` for
completion; stop acknowledges a request, not completed finalization. Root-level
`--json` enables structured output. For unattended capture use a managed systemd
unit with `KillMode=control-group`; no built-in detached mode is provided.

Use the full option names shown above: repeat `--source` for multiple devices
and use plural `--ports` for UDP ports. Root-level options also require their
full names as of 0.12.1; documented full legacy flags remain supported.

The recorder requires platform-provisioned tcpdump with ingress capture support
and appropriate privileges. It preserves sensitive SNMP bytes without changing
forwarding/HA. See [capture configuration and operating limits](TRAP_CAPTURE.md#phase-1-implementation-0110)
before use.

| Phase 2 command | Behavior |
|---|---|
| `capture show <session-id>` | Verify completed files and display source/version/OID summaries |
| `capture export <session-id> --output <absolute-path>` | Create a private uncompressed tar; no overwriting |
| `capture import <absolute-path>` | Validate archive and register a new local session ID |
| `capture pin <session-id>` / `capture unpin <session-id>` | Protect/unprotect a recording from deletion/pruning |
| `capture delete <session-id> --yes` | Explicitly delete an unpinned inactive session |
| `capture prune` | Preview expired completed sessions; disabled by default |
| `capture prune --apply --yes` | Explicitly delete eligible preview candidates |

All commands support root-level `--json`. Archives and their parent directories
must meet the [Phase 2 permissions, format and retention rules](TRAP_CAPTURE.md#phase-2-implementation-0120).
Encrypted SNMPv3 OIDs remain unknown during passive inspection. Managed
[`replay session`](#managed-session-replay) can authenticate/decrypt authorized
v3 captures, convert to v2c and evaluate lab OID routes.

## Module Structure

```
trapninja/cli/
├── __init__.py              # Public API exports
├── parser.py                # Subcommand-based argument parsing
├── executor.py              # Command routing and execution
├── validation.py            # Input validation and sanitization
├── output.py                # Unified output formatting
├── config_commands.py       # Configuration display commands
├── daemon_commands.py       # Daemon control commands
├── filtering_commands.py    # IP/OID filtering commands
├── ha_commands.py           # High Availability commands
├── snmpv3_commands.py       # SNMPv3 credential management
├── cache_commands.py        # Trap caching operations
├── stats_commands.py        # Statistics commands
├── metrics_commands.py      # Prometheus metrics config
├── shadow_commands.py       # Shadow mode commands
├── failover_commands.py     # Failover replay commands
└── sync_commands.py         # Config sync commands
```

---

## Daemon Commands

Control the TrapNinja daemon service.

```bash
trapninja daemon --help
```

### Start/Stop/Restart

```bash
# Start as background daemon
trapninja daemon start

# Start with custom interface and ports
trapninja daemon start --interface eth0 --ports 162,1162

# Start in shadow mode (observe only, no forwarding)
trapninja daemon start --shadow-mode

# Start in mirror mode (parallel capture and forward)
trapninja daemon start --mirror-mode

# Start with parallel capture (sniff mode for coexistence)
trapninja daemon start --parallel

# Start with specific capture mode
trapninja daemon start --capture-mode sniff

# Start with trap logging
trapninja daemon start --shadow-mode --log-traps /var/log/shadow_traps.log

# Stop daemon
trapninja daemon stop

# Restart daemon
trapninja daemon restart

# Restart in shadow mode
trapninja daemon restart --shadow-mode

# Check daemon status
trapninja daemon status
```

Daemon status reports the installed CLI version separately from the version
recorded by the running daemon. A daemon started before runtime version tracking
was added is shown as `unknown`; restart it to populate the running version.

### Shadow/Parallel Mode Options

These options are available for the direct CLI's `start`, `restart`, and
`foreground`. The production container wrapper rejects them on lifecycle
commands; configure `trapninja_daemon_args` instead:

| Option | Description |
|--------|-------------|
| `--shadow-mode` | Observe traps without forwarding (for testing) |
| `--mirror-mode` | Parallel capture and forward (duplicates traps) |
| `--parallel` | Force sniff capture for coexistence |
| `--capture-mode` | Force capture mode: `auto`, `sniff`, or `socket` |
| `--log-traps FILE` | Log all observed traps to file |

### Foreground Mode

Run in foreground on a development/legacy installation for testing and
debugging (not through the container wrapper):

```bash
# Basic foreground mode
trapninja daemon foreground

# With debug logging (global option before the category)
trapninja --debug daemon foreground

# Shadow mode (observe only, no forwarding)
trapninja daemon foreground --shadow-mode

# Mirror mode (parallel capture)
trapninja daemon foreground --mirror-mode

# Log observed traps to file
trapninja daemon foreground --shadow-mode --log-traps /tmp/traps.log

# Force specific capture mode
trapninja daemon foreground --capture-mode sniff
```

### Configuration

```bash
# Show current configuration
trapninja config show

# Show configuration as JSON
trapninja config show --json

# Validate configuration without starting
trapninja config validate

# The daemon config command also supports validation
trapninja daemon config --validate

# Show queue statistics
trapninja daemon queue-stats
```

### Logging Options

Available on the direct CLI's `start`, `restart`, and `foreground` commands.
For a container, configure logging at image/deployment startup; the host
wrapper does not accept extra lifecycle arguments:

```bash
trapninja --debug daemon start
trapninja daemon start --log-max-size 10M --log-backup-count 5
trapninja daemon start --log-compress
```

---

## Filter Commands

Manage trap filtering and redirection rules.

```bash
trapninja filter --help
```

### IP Blocking

```bash
# Block an IP address
trapninja filter block-ip 10.0.1.50

# Unblock an IP address
trapninja filter unblock-ip 10.0.1.50

# List all blocked IPs
trapninja filter list-blocked-ips
```

### OID Blocking

```bash
# Block an OID pattern
trapninja filter block-oid 1.3.6.1.4.1.8072.2.3.0.1

# Unblock an OID pattern
trapninja filter unblock-oid 1.3.6.1.4.1.8072.2.3.0.1

# List all blocked OIDs
trapninja filter list-blocked-oids
```

### IP Redirection

```bash
# Redirect traps from IP to destination group
trapninja filter redirect-ip 10.0.0.1 --tag security

# Remove IP redirection
trapninja filter unredirect-ip 10.0.0.1

# List all IP redirections
trapninja filter list-redirected-ips
```

### OID Redirection

```bash
# Redirect traps with OID to destination group
trapninja filter redirect-oid 1.3.6.1.4.1.9.9.41.2.0.1 --tag security

# Remove OID redirection
trapninja filter unredirect-oid 1.3.6.1.4.1.9.9.41.2.0.1

# List all OID redirections
trapninja filter list-redirected-oids
```

### Redirect Destinations

```bash
# Add redirect destination
trapninja filter add-redirect-dest --tag security --ip 10.1.1.100 --port 162

# Remove redirect destination
trapninja filter remove-redirect-dest --tag security --ip 10.1.1.100 --port 162

# List all redirect destinations
trapninja filter list-redirect-dests

# Show comprehensive redirection help
trapninja filter help
```

---

## HA Commands

Configure and manage High Availability clustering.

```bash
trapninja ha --help
```

### Configuration

```bash
# Configure basic HA peer settings (priority range: 0-255)
trapninja ha configure --mode primary --peer 192.168.1.102 --priority 150

# Configure as secondary node
trapninja ha configure --mode secondary --peer 192.168.1.101 --priority 100

# Configure with custom ports
trapninja ha configure --mode primary --peer 192.168.1.102 \
    --peer-port 60006 --listen-port 60006
```

`ha configure` accepts role, peer address, ports, and priority only. It does
not configure transport credentials or certificates. When HA is enabled,
`shared_secret` is mandatory (at least 32 UTF-8 bytes); mutual TLS is enabled
by default and requires certificate, private-key, and CA paths in the HA
configuration. TLS can be disabled with `tls_enabled: false`, but message
authentication remains mandatory and the peer network must then be isolated.
See [HA.md](HA.md) for the required configuration.

### Status and Control

```bash
# Show HA status
trapninja ha status

# Promote to PRIMARY
trapninja ha promote

# Force promotion without peer coordination
trapninja ha promote --force

# Demote to SECONDARY
trapninja ha demote

# Force failover (for maintenance)
trapninja ha force-failover

# Disable HA
trapninja ha disable

# Show comprehensive HA help
trapninja ha help
```

---

## SNMPv3 Commands

Manage SNMPv3 user credentials for trap decryption.

```bash
trapninja snmpv3 --help
```

### User Management

```bash
# Add SNMPv3 user (interactive - prompts for passwords)
trapninja snmpv3 add-user \
    --username myuser \
    --engine-id 80001f888056565656565656 \
    --auth-protocol SHA \
    --priv-protocol AES128

# Add with inline passwords (for scripting)
trapninja snmpv3 add-user \
    --username myuser \
    --engine-id 80001f888056565656565656 \
    --auth-protocol SHA \
    --auth-passphrase "MyAuthPassword123" \
    --priv-protocol AES128 \
    --priv-passphrase "MyPrivPassword456"

# Remove SNMPv3 user
trapninja snmpv3 remove-user --username myuser --engine-id 80001f88...

# List all SNMPv3 users
trapninja snmpv3 list-users

# Show user details
trapninja snmpv3 show-user --username myuser --engine-id 80001f88...

# Check SNMPv3 status
trapninja snmpv3 status
```

### Testing

```bash
# Test decryption with captured trap
trapninja snmpv3 test-decrypt --trap-file /tmp/trap.bin

# Test and convert to SNMPv2c
trapninja snmpv3 test-decrypt --trap-file /tmp/trap.bin --convert

# Convert and write output to file
trapninja snmpv3 test-decrypt --trap-file ./trap.bin --convert --output ./decrypted.bin
```

See [SNMPV3_CREDENTIALS.md](SNMPV3_CREDENTIALS.md) for complete documentation.

---

## Replay Commands

Development/testing tool for replaying pcap capture files through the processing pipeline.

```bash
trapninja replay --help
```

### Basic Usage

### Managed Session Replay

```bash
trapninja replay session <session-id> --test-profile /etc/trapninja/replay-lab.json --dry-run
trapninja replay session <session-id> --test-profile /etc/trapninja/replay-lab.json --repeat 3
```

Requires a private, self-contained lab profile and allowlist; after import,
use the new local UUID. Defaults: 50 traps/second, idle gaps compressed to one
second, one pass. Ctrl-C cancels. V3 uses explicitly provisioned source
credentials and existing v3-to-v2c conversion; fresh v3 output is deferred.
No live HA/cache/statistics initialization or safety overrides.
See [Phase 3 profiles, reports and limits](TRAP_CAPTURE.md#phase-3-implementation-0130)
and [REPLAY.md](REPLAY.md) before use on a separate lab host.

### Existing File Replay

```bash
# Replay a capture file
trapninja replay run /path/to/traps.pcap

# Dry run (preview without injecting)
trapninja replay run /path/to/traps.pcap --replay-dry-run

# Replay with original inter-packet timing
trapninja replay run /path/to/traps.pcap --replay-realtime

```

The file command accepts `--replay-count N` (default 1; 0 loops until interrupted).
Its timing flag sleeps only positive gaps below five seconds; larger gaps are
skipped, not capped.

### SNMPv3 Regeneration

Legacy **file-only** experimental behavior: engine boots/time are simulated
and regeneration failures can fall back to original bytes. This is not a
standards-qualified fresh lab identity and is unavailable for managed sessions.

```bash
# Regenerate SNMPv3 traps with fresh security state
trapninja replay run /path/to/v3-traps.pcap --regenerate-v3

# Combine with dry run to test credentials
trapninja replay run /path/to/v3-traps.pcap --regenerate-v3 --replay-dry-run
```

### Filtering

```bash
# Only replay from a specific source IP
trapninja replay run /path/to/traps.pcap --replay-filter-src 10.0.0.1
```

See [REPLAY.md](REPLAY.md) for complete documentation.

---

## Cache Commands

Manage the Redis-based trap cache for backfill operations.

`comarch_prod` in the examples is an illustrative destination tag; substitute
the configured tag. Cache commands require a Redis-enabled image profile,
not the current default container image.

```bash
trapninja cache --help
```

### Status and Query

```bash
# Show cache status
trapninja cache status

# Query cached traps
trapninja cache query --destination default --from "-2h" --to now

# Query with limit
trapninja cache query --destination comarch_prod --from "14:30" --to "15:45" --limit 50
```

### Replay

```bash
# Replay cached traps to original destination
trapninja cache replay --destination comarch_prod --from "14:30" --to "15:45"

# Replay with rate limiting
trapninja cache replay --destination default --from "-1h" --to now --rate-limit 1000

# Preview without sending (dry run)
trapninja cache replay --destination default --from "-1h" --to now --dry-run

# Replay to custom destination
trapninja cache replay --destination default --from "-1h" --to now --replay-to 10.1.1.100:162

# Filter by OID prefix
trapninja cache replay --destination default --from "-1h" --to now --oid-filter 1.3.6.1.4.1.9

# Filter by source IP
trapninja cache replay --destination default --from "-1h" --to now --source-filter 10.0.0.

# Exclude specific OID
trapninja cache replay --destination default --from "-1h" --to now --exclude-oid 1.3.6.1.4.1.9.9.41
```

### Maintenance

```bash
# Clear cached entries for destination
trapninja cache clear --destination default

# Clear all cached entries
trapninja cache clear

# Manually trigger retention trim
trapninja cache trim

# Show comprehensive cache help
trapninja cache help
```

See [CACHE.md](CACHE.md) for complete documentation.

---

## Stats Commands

View and export detailed trap statistics.

```bash
trapninja stats --help
```

### Overview

```bash
# Show statistics summary
trapninja stats summary
```

### Top Sources

```bash
# Show top source IPs
trapninja stats top-ips

# Top 20 by different metrics
trapninja stats top-ips -n 20 -s rate      # By current rate
trapninja stats top-ips -n 20 -s peak      # By peak rate
trapninja stats top-ips -n 20 -s blocked   # By blocked count
trapninja stats top-ips -n 20 -s recent    # Most recent
```

### Top OIDs

```bash
# Show top OIDs
trapninja stats top-oids

# Top 20 by rate
trapninja stats top-oids -n 20 -s rate
```

### Detailed Views

```bash
# Details for specific IP
trapninja stats ip 10.0.0.1

# Details with more OIDs
trapninja stats ip 10.0.0.1 --oids 20

# Details for specific OID
trapninja stats oid 1.3.6.1.4.1.9.9.41.2.0.1

# Details with more sources
trapninja stats oid 1.3.6.1.4.1.9.9.41.2.0.1 --sources 20

# Destination statistics
trapninja stats destinations
```

### Export

```bash
# Export full dashboard data
trapninja stats dashboard

# Export to JSON file
trapninja stats export -f json -o /tmp/stats.json

# Export in Prometheus format
trapninja stats export -f prometheus -o /tmp/stats.prom
```

### Maintenance

```bash
# Reset all statistics
trapninja stats reset

# Show diagnostic info
trapninja stats debug

# Show comprehensive stats help
trapninja stats help
```

See [GRANULAR_STATS.md](GRANULAR_STATS.md) for complete documentation.

---

## Metrics Commands

Configure Prometheus metrics export.

```bash
trapninja metrics --help
```

```bash
# Show current metrics configuration
trapninja metrics config

# Set output directory
trapninja metrics set-dir /opt/prometheus/textfiles

# Add global label
trapninja metrics add-label --name region --value us-west
trapninja metrics add-label --name environment --value production

# Remove global label
trapninja metrics remove-label region

# Set export interval (seconds)
trapninja metrics set-interval 30

# Show comprehensive metrics help
trapninja metrics help
```

---

## Shadow Commands

Shadow mode for observation and parallel testing.

```bash
trapninja shadow --help
```

```bash
# Show shadow mode statistics
trapninja shadow status

# Export statistics to JSON
trapninja shadow export
```

For a production container, set `trapninja_daemon_args: "--shadow-mode"` in
deployment inventory and recreate it in an approved window. On a direct
development/legacy installation, use:

```bash
trapninja daemon foreground --shadow-mode
trapninja daemon foreground --mirror-mode
```

See [SHADOW_MODE.md](SHADOW_MODE.md) for complete documentation.

---

## Failover Commands

Manage failover gap detection and replay.

```bash
trapninja failover --help
```

```bash
# Show failover status and tracking info
trapninja failover status

# Detect forwarding gaps
trapninja failover detect

# Auto-detect and replay gaps
trapninja failover replay

# Manual replay with specific time range
trapninja failover replay --destination default --from "-5m" --to now

# Preview without sending
trapninja failover replay --dry-run

# Show comprehensive failover help
trapninja failover help
```

---

## Sync Commands

Configuration synchronization between HA nodes.

```bash
trapninja sync --help
```

```bash
# Sync configs with peer now
trapninja sync now

# Force sync even if versions match
trapninja sync now --force

# Show sync status
trapninja sync status

# Show comprehensive sync help
trapninja sync help
```

See [CONFIG_SYNC.md](CONFIG_SYNC.md) for complete documentation.

---

## Global Options

These are root-parser options and must precede the command category:

| Option | Description |
|--------|-------------|
| `--config-dir PATH` | Configuration directory path |
| `--log-file PATH` | Log file path |
| `--pid-file PATH` | PID file path |
| `--debug` | Enable debug mode with verbose logging |
| `--json` | Output in JSON format |
| `--yes`, `-y` | Skip confirmation prompts |
| `--verbose` | Verbose output |

Examples:

```bash
trapninja --config-dir /etc/trapninja --debug daemon start
trapninja --json stats summary
trapninja --yes cache clear --destination default
```

The global `--json` switch is consumed only by commands that implement JSON
output; it does not make every command emit JSON. `metrics show` also accepts
`--json` after the subcommand and supports `--pretty`.

The hidden legacy flat-flag parser remains only for existing automation. This
reference intentionally provides no legacy command examples or migration
table; use the hierarchical interface for new usage.

---

## Programmatic Usage

### Argument Parsing

```python
from trapninja.cli.parser import create_argument_parser

parser = create_argument_parser()
args = parser.parse_args(["stats", "summary"])
```

### Command Execution

```python
from trapninja.cli import create_argument_parser, execute_command

parser = create_argument_parser()
args = parser.parse_args(["stats", "summary"])
exit_code = execute_command(args)
```

### Input Validation

```python
from trapninja.cli.validation import InputValidator

# Validate IP address
valid_ip = InputValidator.validate_ip("192.168.1.100")

# Validate OID
valid_oid = InputValidator.validate_oid("1.3.6.1.4.1.8072.2.3.0.1")

# Validate port
valid_port = InputValidator.validate_port(162)

# Sanitize string input
safe_str = InputValidator.sanitize_string(user_input)

# Parse size string
bytes_val = InputValidator.parse_size("10M")  # Returns 10485760
```

### Direct Command Calls

```python
from trapninja.cli import daemon_commands, filtering_commands, ha_commands

# Daemon operations
daemon_commands.start()
daemon_commands.stop()
daemon_commands.status()

# Filtering operations
filtering_commands.block_ip("10.0.1.50")
filtering_commands.unblock_ip("10.0.1.50")
filtering_commands.list_blocked_ips()

# HA operations
ha_commands.configure_ha("primary", "192.168.1.102", priority=150)
ha_commands.show_ha_status()
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Command-specific error or unsuccessful operation |
| 2 | Invalid command-line arguments; replay also uses 2 when its safety gate blocks execution |

Other nonzero values are command-specific; the CLI does not define a universal
mapping for configuration, permission, and service-state errors.

---

## Security Notes

### Input Validation

The parser uses `InputValidator` for applicable IP, OID, tag, and port
arguments. This helper is not a general validation layer for all CLI values or
file paths. Its reusable string checks include:

| Check | Description |
|-------|-------------|
| Command injection | Patterns like `; rm`, `\| cat`, backticks |
| Path traversal | Patterns like `../`, `/etc/` |
| XSS patterns | Script tags, javascript: URLs |
| Control characters | Non-printable characters |
| Length limits | Prevents buffer overflow attempts |
| Reserved names | System reserved file/path names |

### Best Practices

```python
# Validate values before passing them to a command function
from trapninja.cli.validation import InputValidator

validated_ip = InputValidator.validate_ip(user_input)
if validated_ip:
    filtering_commands.block_ip(validated_ip)
else:
    print("Invalid IP address")

# Other values and paths need checks appropriate to their use.
```

---

## Troubleshooting

### Import Errors

Ensure you're running from the correct directory:

```bash
# From project root
python -m trapninja.main daemon status

# Or with full path
python /opt/trapninja/trapninja/main.py daemon status
```

### Command Not Found

If a subcommand isn't recognized:

```bash
# Check available commands
trapninja --help
trapninja daemon --help
```

### Cache Issues

Force configuration cache invalidation:

```python
from trapninja.cli.filtering_commands import config_manager
config_manager.invalidate_cache()
```

---

**TrapNinja Version**: 0.13.4
**Python Compatibility**: 3.12+
