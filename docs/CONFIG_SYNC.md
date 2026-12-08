# TrapNinja HA Configuration Synchronization

## Overview

Configuration synchronization keeps shared configurations synchronized between HA cluster nodes. The PRIMARY node is the authoritative source and pushes changes to SECONDARY nodes automatically.

## Architecture

### Container and Deployment Authority

Shared JSON files are written through each container's read-write host
`/etc/trapninja` mount and survive container recreation. Containerisation does
not expand the sync allowlist or sync images, Quadlets, host packages, TLS keys
or node-local statistics.

The external Ansible deployment seeds missing defaults but can manage
`destinations.json` and `ha_config.json` from inventory. Coordinate deployment
authority with PRIMARY-owned sync and runtime CLI edits; redeployment must not
unexpectedly restore older routing rules. Apply host/image changes per node,
secondary first. See [CONTAINER.md](CONTAINER.md#runtime-changes).

```
┌──────────────────────────────────────────────────────────────────────┐
│                    CONFIG SYNC ARCHITECTURE                           │
│                                                                       │
│   PRIMARY Node                           SECONDARY Node               │
│   ┌─────────────────────┐               ┌─────────────────────┐      │
│   │  Config Files       │               │  Config Files       │      │
│   │  ┌───────────────┐  │               │  ┌───────────────┐  │      │
│   │  │destinations   │──┼───Push────────┼─►│destinations   │  │      │
│   │  │blocked_ips    │──┼───────────────┼─►│blocked_ips    │  │      │
│   │  │blocked_traps  │──┼───────────────┼─►│blocked_traps  │  │      │
│   │  │redirected_*   │──┼───────────────┼─►│redirected_*   │  │      │
│   │  └───────────────┘  │               │  └───────────────┘  │      │
│   │                     │               │                     │      │
│   │  Local Only:        │               │  Local Only:        │      │
│   │  ┌───────────────┐  │               │  ┌───────────────┐  │      │
│   │  │ha_config      │  │   (NOT        │  │ha_config      │  │      │
│   │  │cache_config   │  │   SYNCED)     │  │cache_config   │  │      │
│   │  │listen_ports   │  │               │  │listen_ports   │  │      │
│   │  └───────────────┘  │               │  └───────────────┘  │      │
│   └─────────────────────┘               └─────────────────────┘      │
│              │                                    ▲                   │
│              │          HA TCP Channel            │                   │
│              └──────────────────────────────────►─┘                   │
│                   (Uses existing HA sockets)                          │
└──────────────────────────────────────────────────────────────────────┘
```

## Synchronized vs Local Configurations

### Synchronized Configurations (Shared Between Nodes)

These configurations define trap handling behavior and should be identical across all HA nodes:

| File | Description |
|------|-------------|
| `destinations.json` | Forward destinations for traps |
| `blocked_ips.json` | Blocked source IP addresses |
| `blocked_traps.json` | Blocked trap OIDs |
| `redirected_ips.json` | IP-based redirection rules |
| `redirected_oids.json` | OID-based redirection rules |
| `redirected_destinations.json` | Redirection target destinations |

### Local-Only Configurations (Node-Specific)

Only the six files above are accepted by the synchronization allowlist.
All other files remain local, including:

| File | Description |
|------|-------------|
| `ha_config.json` | HA mode, priority, peer address |
| `cache_config.json` | Redis cache settings |
| `listen_ports.json` | Listening ports |
| `capture_config.json` | Packet capture settings |
| `shadow_config.json` | Shadow mode settings |
| `stats_config.json` | Statistics settings |
| `sync_config.json` | Config sync settings |
| `trapninja.json` | Main capture/interface settings |
| `metrics_config.json` | Node metrics output and labels |
| `diagnostics_config.json` | Node pipeline diagnostics |
| `snmpv3_credentials.json` | Node credentials |

## Quick Start

### Enable Config Sync on Both Nodes

Config sync is enabled automatically when HA is configured. Verify status:

```bash
# Check sync status
trapninja sync status

# Restart services
trapninja daemon restart
```

### Verify Sync Status

```bash
trapninja sync status
```

Illustrative excerpt (values depend on the daemon):
```
======================================================================
Config Sync Status
======================================================================

Runtime Status:
  Is Primary: True
  Config Dir: /etc/trapninja
  Peer: 192.168.1.102:60006

Checksums:
  Local:  a3f82b1c...
  Remote: a3f82b1c...
  Status: In sync

Statistics:
  Pulls completed: 0
  Pushes completed: 12
  Pull failures: 0
  Push failures: 0
  Last sync: 5.2s ago

HA Status:
  State: primary
  Forwarding: True
  Peer Connected: True
======================================================================
```

## Configuration

### sync_config.json

**Legacy reference only:** the current `ConfigSyncManager` does not load this
file. None of the following keys controls runtime synchronization, including
`enabled`. They are shown only to identify legacy configurations:

```json
{
  "enabled": true,
  "sync_on_startup": true,
  "sync_on_promotion": true,
  "push_on_file_change": true,
  "version_check_interval": 30,
  "primary_authority": true,
  "sync_timeout": 10.0
}
```

### Legacy Options (Not Read)

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | false | Enable config synchronization |
| `sync_on_startup` | bool | true | Sync configs when service starts |
| `sync_on_promotion` | bool | true | Push configs when becoming PRIMARY |
| `push_on_file_change` | bool | true | Auto-push when local configs change |
| `version_check_interval` | int | 30 | Seconds between version checks (SECONDARY) |
| `primary_authority` | bool | true | Only PRIMARY can push changes |
| `sync_timeout` | float | 10.0 | Timeout for sync operations |

## How It Works

### Automatic Sync Flow

1. **Startup Sync**: When service starts, SECONDARY requests configs from PRIMARY
2. **File Monitoring**: PRIMARY monitors config files for changes
3. **Auto Push**: When a synced config changes on PRIMARY, it's pushed to SECONDARY
4. **Checksum Checking**: Heartbeats carry a combined SHA-256 checksum
5. **Pull on Mismatch**: After three checksum mismatches, SECONDARY schedules a pull

The current monitor checks local shared files every 10 seconds. Config sync
starts when the HA cluster is supplied a configuration directory. These timings
are implementation defaults, not settings from `sync_config.json`.

### Failover Behavior

When failover occurs:

1. **New PRIMARY** (was SECONDARY): Becomes authoritative; the monitor pushes subsequent detected changes
2. **New SECONDARY** (was PRIMARY): Pulls configs from new PRIMARY

There is no unconditional immediate push solely on promotion. Use
`trapninja sync now` on PRIMARY to request a push explicitly.

### Version Tracking

The active manager hashes each shared file and combines those hashes for drift
detection. Bundles contain configs, a checksum, timestamp and source instance.
The versioned `ConfigEntry` helpers in `ha/sync/config_bundle.py` are separate
from the manager's active `ConfigBundle`; do not assume per-file revision
negotiation or rejection of older bundle timestamps.

## CLI Commands

### Status Commands

```bash
# Show sync status
trapninja sync status

# Show sync help
trapninja sync help
```

### Manual Sync Commands

```bash
# Trigger sync now
trapninja sync now

# Accepted compatibility option; current runtime follows the same role-based sync path
trapninja sync now --force
```

## Integration with HA

Config sync uses the authenticated HA TCP transport (HMAC-SHA-256, sequence
validation, and length-prefixed messages). TLS 1.3 mutual authentication is
enabled by default. The HA `tls_enabled` setting also controls config sync:
explicitly disabling TLS leaves config-sync contents unencrypted but retains
authentication and replay checks. Both peers must be configured and upgraded together; see
[HA configuration](./HA.md#authenticated-ha-channel).

```
┌─────────────┐                      ┌─────────────┐
│   PRIMARY   │                      │  SECONDARY  │
│             │                      │             │
│  HA Cluster │◄────Heartbeat───────►│  HA Cluster │
│             │                      │             │
│  Config     │─────Config Push────►│  Config     │
│  Sync Mgr   │◄────Version Req─────│  Sync Mgr   │
│             │─────Version Resp───►│             │
└─────────────┘                      └─────────────┘
```

### Message Types

| Message | Direction | Description |
|---------|-----------|-------------|
| `config_request` | SECONDARY → PRIMARY | Request full config data |
| `config_response` | PRIMARY → SECONDARY | Return full config data |
| `config_push` | PRIMARY → SECONDARY | Push updated config |
| acknowledgement object | SECONDARY → PRIMARY | Authenticated JSON object with `success` and `message` or `error` |

## Conflict Resolution

### Primary Authority Mode (Default)

Authority checks are enforced by node role, not the legacy `primary_authority` key:

- Only PRIMARY can push configs
- PRIMARY rejects incoming config pushes; SECONDARY accepts them from the authenticated peer
- Ensures single source of truth

### Split-Brain Handling

During split-brain:

- Nodes that remain PRIMARY reject incoming config pushes
- Both nodes may have different configs
- After resolution, verify checksums and explicitly sync from the winning PRIMARY if needed

### Manual Override

`--force` is accepted by the CLI and passed to `HACluster.sync_config()`, but
the current method does not use it to bypass role/authority checks:

```bash
# SECONDARY pulls from PRIMARY; this cannot overwrite PRIMARY from SECONDARY
trapninja sync now --force
```

## Troubleshooting

### Sync Not Working

1. Check sync is enabled:
   ```bash
   trapninja sync status
   ```

2. Verify HA connectivity:
   ```bash
   trapninja ha status
   ```

3. Check logs:
   ```bash
   grep "Config sync" /var/log/trapninja/trapninja.log
   ```

### Version Mismatch Persists

1. Check for local file permissions:
   ```bash
   ls -la /etc/trapninja/
   ```

2. Force a full sync:
   ```bash
   # On SECONDARY
   trapninja sync now --force
   ```

### Push Rejected

If PRIMARY's push is rejected:

1. Check peer is SECONDARY:
   ```bash
   ssh peer "trapninja ha status"
   ```

2. Check for split-brain condition

3. Check both nodes' live roles; the legacy `primary_authority` key is not read

## Best Practices

### Configuration Changes

1. **Always make changes on PRIMARY**: Edit configs on the PRIMARY node
2. **Verify sync**: Check `trapninja sync status` after changes
3. **Document changes**: Use version control for config files

### Failover Procedures

1. Before planned failover:
   - Verify configs are in sync: `trapninja sync status`
   
2. After failover:
   - Request a push on the new PRIMARY if needed: `trapninja sync now`
   - Verify SECONDARY received updates

### Monitoring

1. Monitor live sync counters with `trapninja sync status`. The current
   Prometheus exporter does not emit dedicated `trapninja_sync_*` metrics.

2. Alert on:
   - Persistent version mismatches
   - Sync errors
   - Conflicts

## Example Scenarios

### Scenario 1: Add New Destination on PRIMARY

```bash
# On PRIMARY - edit config
vi /etc/trapninja/destinations.json
# Add new destination

# PRIMARY's monitor detects changes (10-second implementation interval)
# Or manually push:
trapninja sync now

# Verify on SECONDARY
ssh secondary "trapninja sync status"
```

### Scenario 2: Initial Setup with Existing Configs

```bash
# Configure HA on both nodes first
# Provision the shared secret and TLS files in ha_config.json on both nodes;
# ha configure sets role/peer settings but does not provision transport credentials.
# On PRIMARY:
trapninja ha configure --mode primary --peer 192.168.1.102 --priority 150

# On SECONDARY:
trapninja ha configure --mode secondary --peer 192.168.1.101 --priority 100

# Start PRIMARY first
trapninja daemon start

# Start SECONDARY - will pull configs automatically
trapninja daemon start
```

### Scenario 3: Recover from Split-Brain

```bash
# After split-brain is resolved, check configs
trapninja sync status

# If configs differ, force sync from authoritative node
# On PRIMARY:
trapninja sync now

# If PRIMARY has wrong config, restore the intended files on PRIMARY first,
# then push again. --force cannot reverse the authority direction.
```

---

**Last Updated**: 2026-11-16
