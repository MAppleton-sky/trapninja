# CLI Module — Scoped Rules

> Read `../../../CLAUDE.md` for project-wide rules. This file adds **CLI-specific constraints**.

## CLI Design Principles

The CLI is the primary operational interface for NOC staff and automation tooling.
It must be discoverable, consistent, and produce clear output under all conditions.

### Subcommand Structure (Enforced)
New documented commands follow the pattern: `trapninja <group> <action> [options]`.
Global options such as `--debug`, `--json`, and `--yes` precede the command
group (for example, `trapninja --debug daemon foreground`).

| Group | Actions |
|-------|---------|
| `config` | `show`, `destinations`, `blocked-ips`, `blocked-oids`, `redirected-ips`, `redirected-oids`, `redirect-dests`, `listen-ports`, `validate` |
| `stats` | `summary`, `top-ips`, `top-oids`, `ip`, `oid`, `destinations`, `dashboard`, `export`, `reset`, `debug` |
| `ha` | `configure`, `status`, `promote`, `demote`, `force-failover`, `disable` |
| `cache` | `status`, `query`, `replay`, `clear`, `trim` |
| `daemon` | `start`, `stop`, `restart`, `status`, `foreground`, `config`, `queue-stats` |
| `metrics` | `show`, `config`, `set-dir`, `add-label`, `remove-label`, `set-interval` |
| `filter` | `block-ip`, `unblock-ip`, `list-blocked-ips`, `block-oid`, `unblock-oid`, `list-blocked-oids`, `redirect-ip`, `unredirect-ip`, `list-redirected-ips`, `redirect-oid`, `unredirect-oid`, `list-redirected-oids`, `add-redirect-dest`, `remove-redirect-dest`, `list-redirect-dests` |
| `snmpv3` | `add-user`, `remove-user`, `list-users`, `show-user`, `status`, `test-decrypt` |
| `shadow` | `status`, `export` |
| `failover` | `status`, `detect`, `replay` |
| `sync` | `now`, `status` |
| `replay` | `run` |
| `capture` | `start`, `stop`, `status`, `list`, `show`, `export`, `import`, `pin`, `unpin`, `delete`, `prune` (independent recording/catalogue) |

The parser also registers a `help` action within command groups. A hidden flat-flag
compatibility parser remains for existing automation; do not extend it without an
explicit migration need. New commands and documentation must use the hierarchical
subcommand interface.

### Command Registry Pattern
- All commands registered via `registry.py` — no direct conditional dispatch in `parser.py`.
- Each command group has its own file in `cli/` and corresponding parser in `cli/parsers/`.
- Adding a new command: add to the registry and parser — no changes to core CLI logic.

### Output Formatting Rules
- Default output: human-readable tables / key-value for NOC operators.
- `--json` is a root-level option, but JSON output is handler-specific; it is not
  implemented uniformly for every command. Some commands also define their own
  JSON option.
- There is no `--quiet` option in the current parser.
- Do not assume a universal output stream or exit-code mapping: parser usage
  errors exit with code 2, while handler output and return codes are command-specific.

### Error Messages
Format: `ERROR [<component>]: <what failed>. <why it failed>. <what to do>.`

Example:
```
ERROR [ha]: Cannot promote to Primary. Redis connection refused at 10.0.0.5:6379.
Check that Redis is running and reachable, then retry.
```

### Validation (`validation.py`)
- Validate all user-supplied values before sending to the daemon.
- Reject invalid IP addresses, port numbers out of range, unknown OID formats.
- Path inputs: validate against traversal (`../`) and enforce allowed base directories.

### Control Socket (`control.py`)
- CLI communicates with the daemon via Unix domain socket.
- Socket path must be validated (no traversal, within expected directory).
- Timeout all socket operations — never hang indefinitely waiting for daemon response.
- Rate-limit control operations at the socket level.

### Testing Requirements
- Parser tests: all valid and invalid argument combinations
- Executor tests: command dispatch, error propagation
- Output tests: correct formatting for both human and JSON modes
- Validation tests: all rejection cases (bad IP, bad path, bad OID, etc.)
- Control socket tests: timeout handling, connection refused, daemon response errors
