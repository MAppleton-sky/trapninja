# TrapNinja CLI Module

**TrapNinja Version:** 0.13.4

## Overview

The CLI module provides a clean, modular command-line interface for TrapNinja using a **subcommand-based structure** for better discoverability. The code is organized by functional concern for maintainability, testability, and extensibility.

## Architecture

### Deployment Wrapper Boundary

The Python registry/parser remains unchanged by containerisation. Production
adds a host shell wrapper that delegates ordinary commands to
`podman exec ... python -m trapninja.main` and maps bare daemon lifecycle commands
to systemd. Lifecycle options and `daemon foreground` are rejected before
Python dispatch; modes come from deployment `trapninja_daemon_args`.

Direct daemon-mode/foreground examples below describe the Python API or
development/legacy installations, not production wrapper invocations. File
arguments and the control socket live in the container filesystem; arbitrary
host environment variables are not forwarded. Cache/failover examples require
an optional Redis-enabled image, absent from the current profile.
See [CLI.md](CLI.md#container-cli-contract) and [CONTAINER.md](CONTAINER.md).

### Module Structure

```
trapninja/cli/
├── __init__.py              # Public API exports
├── parser.py                # Compatibility shim → re-exports from cli/parsers/
├── validation.py            # Input validation and sanitization
├── executor.py              # Command orchestration and execution
├── output.py                # Reusable output formatting utilities
├── registry.py              # Declarative command dispatch
├── command_base.py          # Shared command/config helpers
├── config_commands.py       # Configuration display and validation
├── daemon_commands.py       # Daemon control commands
├── filtering_commands.py    # IP/OID filtering commands
├── ha_commands.py           # High Availability commands
├── cache_commands.py        # Redis cache commands
├── stats_commands.py        # Statistics display commands
├── shadow_commands.py       # Shadow/mirror mode commands
├── snmpv3_commands.py       # SNMPv3 credential management
├── sync_commands.py         # Config sync commands
├── failover_commands.py     # Failover replay commands
├── metrics_commands.py      # Prometheus metrics configuration
├── replay_commands.py       # Capture-file replay entry point
└── parsers/                 # Argument parser definitions (sub-package)
    ├── __init__.py           # Re-exports create_argument_parser()
    ├── base.py               # Shared parser utilities and global options
    ├── daemon.py             # Daemon subcommand argument definitions
    ├── config.py             # Config subcommand argument definitions
    ├── filtering.py          # Filter subcommand argument definitions
    ├── ha.py                 # HA subcommand argument definitions
    ├── snmpv3.py             # SNMPv3 subcommand argument definitions
    ├── cache.py              # Cache subcommand argument definitions
    ├── stats.py              # Stats subcommand argument definitions
    ├── metrics.py            # Metrics subcommand argument definitions
    ├── shadow.py             # Shadow subcommand argument definitions
    ├── failover.py           # Failover subcommand argument definitions
    ├── sync.py               # Sync subcommand argument definitions
    ├── replay.py             # Capture-file replay argument definitions
    └── legacy.py             # Hidden flat-flag compatibility parser
```

### Design Principles

1. **Single Responsibility**: Each module handles one specific concern
2. **Separation of Concerns**: Parsing, validation, and execution are separate
3. **Testability**: Each module can be tested independently
4. **Security**: All user input is validated before processing
5. **Maintainability**: Clear structure makes code easy to navigate and modify

## Module Descriptions

### `parser.py`
**Purpose**: Compatibility shim — re-exports `create_argument_parser()` from `cli/parsers/`

This file exists to preserve backward-compatible imports. All argument parser
definitions live in the `cli/parsers/` sub-package.

**Example**:
```python
# Both imports work; use the parsers/ package in new code
from trapninja.cli.parser import create_argument_parser       # shim
from trapninja.cli.parsers import create_argument_parser      # canonical

parser = create_argument_parser()
args = parser.parse_args(["stats", "summary"])
```

### `parsers/` sub-package
**Purpose**: All argument parser definitions, split by command category

| Module | Defines parsers for |
|--------|--------------------|
| `base.py` | Global options (`--config-dir`, `--debug`, `--json`, etc.) |
| `daemon.py` | `daemon` subcommands |
| `config.py` | `config` subcommands |
| `filtering.py` | `filter` subcommands |
| `ha.py` | `ha` subcommands |
| `snmpv3.py` | `snmpv3` subcommands |
| `cache.py` | `cache` subcommands |
| `stats.py` | `stats` subcommands |
| `metrics.py` | `metrics` subcommands |
| `shadow.py` | `shadow` subcommands |
| `failover.py` | `failover` subcommands |
| `sync.py` | `sync` subcommands |
| `replay.py` | `replay` subcommand |
| `legacy.py` | Hidden flat-flag compatibility arguments |

### `validation.py`
**Purpose**: Reusable input validation and string sanitization

**Key Classes**:
- `InputValidator`: Cached validators for IP, OID, tag, port, CIDR, and string values
- `SecurityError`: Defined exception type for validation-related failures

**Key Functions**:
- `validate_ip()`: Validate IP addresses
- `validate_oid()`: Validate SNMP OIDs
- `validate_port()`: Validate port numbers
- `validate_tag()`: Validate destination group tags
- `sanitize_string()`: Remove dangerous characters
- `parse_size()`: Parse size strings (e.g., "10M", "1G")

**Checks provided by these helpers**:
- Pattern matching for command injection attempts
- Path traversal detection
- XSS-like pattern detection
- Input length limits
- Control character removal
- Reserved name checking

**Example**:
```python
from trapninja.cli.validation import InputValidator

# Validate and sanitize an IP address
valid_ip = InputValidator.validate_ip("192.168.1.100")
if valid_ip:
    # Use the validated IP
    pass

# Validate an OID
valid_oid = InputValidator.validate_oid("1.3.6.1.4.1.8072.2.3.0.1")
if valid_oid:
    # Use the validated OID
    pass
```

### `executor.py`
**Purpose**: Orchestrate command execution based on parsed arguments

**Key Functions**:
- `execute_command()`: Main dispatcher that routes to appropriate handler
- `update_global_config()`: Apply command-line config overrides

**Features**:
- Centralized command routing
- Global configuration updates
- Error handling and exit code management
- Support for foreground daemon mode

### `output.py`
**Purpose**: Reusable output formatting helpers. Current command handlers do
not all use this module, so its JSON and quiet settings are not universal CLI
options.

The module exposes an `output` (`CLIOutput`) instance with methods such as
`table()`, `data()`, `error()`, and `success()`, plus `configure_output()`.

### `daemon_commands.py`
**Purpose**: Handle daemon lifecycle operations

**Key Functions**:
- `start()`: Start TrapNinja as daemon
- `stop()`: Stop running daemon
- `restart()`: Restart daemon
- `status()`: Check daemon status
- `run_foreground()`: Run in foreground with optional debug mode

**CLI Commands**:
```bash
trapninja daemon start              # Start as daemon
trapninja daemon stop               # Stop daemon
trapninja daemon restart            # Restart daemon
trapninja daemon status             # Show status
trapninja daemon foreground         # Run in foreground
trapninja --debug daemon foreground # Run with debug logging
trapninja config show               # Show configuration
```

### `filtering_commands.py`
**Purpose**: Manage IP and OID filtering rules

**Key Classes**:
- `ConfigManager`: Thread-safe configuration file management with caching

**Key Functions**:
- `block_ip()`: Add IP to blocked list
- `unblock_ip()`: Remove IP from blocked list
- `list_blocked_ips()`: Display all blocked IPs
- `block_oid()`: Add OID to blocked list
- `unblock_oid()`: Remove OID from blocked list
- `list_blocked_oids()`: Display all blocked OIDs

**CLI Commands**:
```bash
trapninja filter block-ip 10.0.1.50      # Block an IP
trapninja filter unblock-ip 10.0.1.50    # Unblock an IP
trapninja filter list-blocked-ips        # List blocked IPs
trapninja filter block-oid 1.3.6.1...    # Block an OID
trapninja filter unblock-oid 1.3.6.1...  # Unblock an OID
trapninja filter list-blocked-oids       # List blocked OIDs
```

**Features**:
- Atomic file operations (write to temp, then rename)
- Thread-safe with per-file locking
- Configuration caching for performance
- Automatic validation of all inputs

### `ha_commands.py`
**Purpose**: Configure and manage High Availability

**Key Functions**:
- `configure_ha()`: Configure HA mode, peer, and priority
- `disable_ha()`: Disable HA functionality
- `show_ha_status()`: Display detailed HA status
- `force_failover()`: Manually trigger failover (maintenance)
- `promote_to_primary()`: Promote to PRIMARY
- `demote_to_secondary()`: Demote to SECONDARY

**CLI Commands**:
```bash
trapninja ha status                      # Show HA status
trapninja ha help                        # Show HA help
trapninja ha promote                     # Promote to PRIMARY
trapninja ha promote --force             # Force promote
trapninja ha demote                      # Demote to SECONDARY
trapninja ha force-failover              # Force failover
trapninja ha configure --mode primary --peer 192.168.1.102 --priority 150
trapninja ha disable                     # Disable HA
```

### `cache_commands.py`
**Purpose**: Redis cache operations

**Command handlers**: `show_cache_status()`, `query_cache()`,
`replay_cache()`, `clear_cache()`, and `trim_cache()`.

**CLI Commands**:
```bash
trapninja cache status                   # Show cache status
trapninja cache help                     # Show cache help
trapninja cache query --destination comarch_prod --from "-2h" --to "-1h"
trapninja cache replay --destination comarch_prod --from "14:30" --to "15:45"
trapninja cache replay --destination default --from "-1h" --to now --dry-run
trapninja cache clear --destination comarch_prod
```

`comarch_prod` above is an illustrative configured destination tag, not an
inventory/server name. These cache commands require an optional Redis-enabled
image profile.

### `stats_commands.py`

**Purpose**: Display granular statistics

**Command handlers**: `handle_stats_summary()`, `handle_stats_top_ips()`,
`handle_stats_top_oids()`, `handle_stats_ip_detail()`,
`handle_stats_oid_detail()`, `handle_stats_destinations()`,
`handle_stats_dashboard()`, `handle_stats_export()`, `handle_stats_reset()`,
and `handle_stats_debug()`.

**CLI Commands**:
```bash
trapninja stats summary                  # Statistics summary
trapninja stats help                     # Statistics help
trapninja stats top-ips                  # Top source IPs
trapninja stats top-ips -n 20 -s rate    # Top 20 by rate
trapninja stats top-oids                 # Top OIDs
trapninja stats ip 10.0.0.1              # IP details
trapninja stats oid 1.3.6.1.4.1.9        # OID details
trapninja stats destinations             # Destination stats
trapninja stats export -f json -o ./stats.json
```

### `shadow_commands.py`
**Purpose**: Shadow and mirror mode operations

**Command helpers**: `show_shadow_status()` and `export_shadow_stats()`.
Runtime mode is selected through direct daemon start/restart/foreground options,
or deployment `trapninja_daemon_args` for a container; there are no
`shadow enable` or `shadow disable` subcommands.

**CLI Commands**:
```bash
trapninja shadow status                  # Show shadow status
trapninja shadow export                  # Export shadow stats
trapninja daemon start --shadow-mode     # Start in shadow mode
trapninja daemon start --mirror-mode     # Start in mirror mode
```

### `snmpv3_commands.py`
**Purpose**: SNMPv3 credential management

**Command handlers**: `handle_snmpv3_add_user()`,
`handle_snmpv3_remove_user()`, `handle_snmpv3_list_users()`,
`handle_snmpv3_show_user()`, `handle_snmpv3_status()`, and
`handle_snmpv3_test_decrypt()`.

**CLI Commands**:
```bash
trapninja snmpv3 status                  # Show SNMPv3 status
trapninja snmpv3 add-user --username USER --engine-id ID --auth-protocol SHA
trapninja snmpv3 remove-user --username USER --engine-id ID
trapninja snmpv3 list-users              # List configured users
trapninja snmpv3 test-decrypt --trap-file /tmp/trap.bin
```

### `sync_commands.py`
**Purpose**: Configuration synchronization between HA nodes

**Command helpers**: `sync_now()` and `show_sync_status()`.

**CLI Commands**:
```bash
trapninja sync status                    # Show sync status
trapninja sync now                       # Trigger sync
trapninja sync now --force               # Force sync
trapninja sync help                      # Show sync help
```

### `failover_commands.py`
**Purpose**: Failover replay operations

**Command helpers**: `show_failover_status()`, `detect_gaps()`, and
`trigger_manual_replay()`.

**CLI Commands**:
```bash
trapninja failover status                # Show failover status
trapninja failover detect                # Detect gaps
trapninja failover replay                # Replay gaps
trapninja failover replay --dry-run      # Preview replay
trapninja failover help                  # Show failover help
```

### `metrics_commands.py`
**Purpose**: Configure Prometheus metrics export

**CLI Commands**:
```bash
trapninja metrics show                   # Show live metrics
trapninja metrics config                 # Show metrics config
trapninja metrics set-dir /opt/metrics   # Set output directory
trapninja metrics add-label --name env --value prod
trapninja metrics remove-label env
trapninja metrics set-interval 30        # Set export interval
trapninja metrics help                   # Show metrics help
```

## Usage Examples

### From Command Line

```bash
# Start daemon
trapninja daemon start

# Configure High Availability
trapninja ha configure --mode primary --peer 192.168.1.102 --priority 150

# Block an IP
trapninja filter block-ip 10.0.1.50

# View statistics
trapninja stats summary
trapninja stats top-ips -n 20 -s rate

# Cache operations
trapninja cache status
trapninja cache replay --destination default --from "-2h" --to "-1h"

# Run in foreground with debug
trapninja --debug daemon foreground
```

### Programmatic Usage

```python
from trapninja.cli import create_argument_parser, execute_command

parser = create_argument_parser()
args = parser.parse_args(["stats", "summary"])
exit_code = execute_command(args)
```

`execute_command()` performs the requested operation. The command modules are
implementation helpers rather than a stable programmatic API; in particular,
commands that modify configuration or start services should only be called
when their operational effects are intended.

## Testing

Each module can be tested independently:

```python
# Test validation
def test_ip_validation():
    from trapninja.cli.validation import InputValidator
    
    assert InputValidator.validate_ip("192.168.1.1") == "192.168.1.1"
    assert InputValidator.validate_ip("invalid") is None
    assert InputValidator.validate_ip("256.1.1.1") is None

# Test filtering commands
def test_block_ip(monkeypatch):
    from trapninja.cli import filtering_commands
    
    # Mock the config manager
    # ... test implementation
```

## Configuration Management

The CLI module uses `ConfigManager` for thread-safe configuration file operations:

The command base includes JSON configuration I/O and filtering helpers. Do not
assume all CLI commands use a shared cache, per-file locks, or atomic writes;
those behaviors are implementation-specific.

## Security Considerations

### Input Validation

`InputValidator` provides reusable helpers that:
- Removes control characters
- Detects command injection patterns
- Detect some path traversal patterns in strings
- Enforces length limits
- Uses LRU caching for performance

### Secure Patterns

**DO**:
```python
# Always validate before use
validated_ip = InputValidator.validate_ip(user_input)
if validated_ip:
    # Use validated_ip
```

**DON'T**:
```python
# Do not treat validation helpers as a substitute for context-specific checks.
```

## Extension Guidelines

### Adding New Commands

1. **Create command function in appropriate module**:
   ```python
   # In filtering_commands.py
   def block_subnet(subnet: str) -> bool:
       """Block entire subnet"""
       # Implementation
   ```

2. **Add subcommand to parser**:
   ```python
   # In cli/parsers/filtering.py - add to filter subparser
   filter_parser.add_parser('block-subnet', help='Block entire subnet')
   ```

3. **Add validation if needed**:
   ```python
   # In validation.py
   @classmethod
   def validate_subnet(cls, subnet_str: str) -> Optional[str]:
       # Validation logic
   ```

4. **Register the command handler in `registry.py`** for the category/action.

### Adding New Command Categories

For entirely new command categories:

1. Create a command module under `trapninja/cli/`.
2. Add and assemble a parser under `trapninja/cli/parsers/`.
3. Register the handler in `registry.py`.

## Command Reference Summary

| Category | Commands |
|----------|----------|
| **daemon** | `start`, `stop`, `restart`, `status`, `foreground`, `config`, `queue-stats` |
| **config** | `show`, `destinations`, `blocked-ips`, `blocked-oids`, `redirected-ips`, `redirected-oids`, `redirect-dests`, `listen-ports`, `validate` |
| **filter** | `block-ip`, `unblock-ip`, `list-blocked-ips`, `block-oid`, `unblock-oid`, `list-blocked-oids`, `redirect-ip`, `unredirect-ip`, `list-redirected-ips`, `redirect-oid`, `unredirect-oid`, `list-redirected-oids`, `add-redirect-dest`, `remove-redirect-dest`, `list-redirect-dests` |
| **ha** | `status`, `promote`, `demote`, `force-failover`, `configure`, `disable`, `help` |
| **cache** | `status`, `query`, `replay`, `clear`, `trim`, `help` |
| **stats** | `summary`, `top-ips`, `top-oids`, `ip`, `oid`, `destinations`, `dashboard`, `export`, `reset`, `debug` |
| **snmpv3** | `status`, `add-user`, `remove-user`, `list-users`, `show-user`, `test-decrypt` |
| **shadow** | `status`, `export` |
| **failover** | `status`, `detect`, `replay`, `help` |
| **sync** | `status`, `now`, `help` |
| **metrics** | `show`, `config`, `set-dir`, `add-label`, `remove-label`, `set-interval`, `help` |
| **replay** | `run` |

The hidden legacy flat-flag parser remains only for existing automation. This
document intentionally shows only the hierarchical interface; do not use or
extend legacy flags for new commands.

## Performance Considerations

- **LRU Caching**: Validation functions use `@lru_cache` for performance
- **Precompiled Patterns**: Regex patterns compiled once at module load
- **Configuration Caching**: Reduces file I/O for frequently accessed configs
- **Atomic Operations**: Write operations are fast due to temp file strategy

## Related Documentation

| Document | Contents |
|----------|----------|
| [CLI.md](CLI.md) | Full CLI reference with all options |
| [USER_GUIDE.md](USER_GUIDE.md) | User-friendly operations guide |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture overview |
