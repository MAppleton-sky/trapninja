---
applyTo: "src/trapninja/cli/**"
---

# CLI — Structure and Standards

## Subcommand Structure

TrapNinja uses a **Command Registry pattern** — not a monolithic if/elif CLI handler. All subcommands are registered handlers. New commands are added by registering, not by editing a dispatcher.

Current command structure:
```
trapninja daemon start
trapninja daemon stop
trapninja daemon status
trapninja config show
trapninja config validate
trapninja stats summary
trapninja stats export --format json
trapninja metrics show
```

## Legacy Flat-Flag Compatibility

The current v0.13.0 implementation retains hidden legacy flat-flag parsing for
existing automation. Do not add new legacy flags or expand the compatibility
layer without an explicit migration need; new commands and documentation use
the hierarchical subcommand interface.

## Error Messages

CLI error messages must be:
- Specific about what failed
- Specific about why
- Specific about what the operator should do to fix it

```python
# GOOD
print("ERROR: destinations.json is missing. "
      "Create /etc/trapninja/destinations.json as a JSON list of [IP, port] pairs.")
sys.exit(1)

# BAD
print("Configuration error")
sys.exit(1)
```

## No Sensitive Data in CLI Output

CLI output must never display SNMPv3 credentials, auth keys, priv keys, or community strings. When showing config, display masked values (`***`) for credential fields.

## Baseline Commands

The current parser does not register `stats baseline save` or `stats baseline
compare`. Do not document them as implemented commands. Baseline design and
storage remain node-local: `/etc/trapninja/baselines/`. Do not introduce
cross-node statistics synchronization.
