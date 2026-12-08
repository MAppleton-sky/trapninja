# TrapNinja High Availability Guide

## Overview

TrapNinja supports High Availability (HA) clustering with automatic failover for environments requiring 99.999% uptime. The HA system uses a Primary/Secondary model where only the PRIMARY node forwards traps.

## Architecture

### Container Runtime

Each node runs one systemd-managed rootful Podman container with host
networking. HA still uses native authenticated TCP, not container orchestration
or Redis arbitration. Configure host firewall rules and node-local interfaces;
container networking does not provision a VIP or peer reachability.

Certificate/key/CA paths must be readable inside the container, normally under
protected `/etc/trapninja` storage. Host files outside mounts are not visible.
Use the host wrapper for `ha status` and lifecycle commands.

Upgrade/restart one node at a time, secondary first, explicitly limiting the
external deployment playbook. It defaults to restarting changed inputs.
The current image does not include the Redis Python client, so do not assume
cache-backed failover recovery from the architectural examples below.
Persistent files survive recreation; in-memory queues/statistics do not.
See [upgrade and rollback](CONTAINER.md#upgrade-and-rollback) and
[deployment acceptance](CONTAINER.md#deployment-acceptance-checks).

```
┌─────────────────────────────────────────────────────────────────────┐
│                      HA CLUSTER                                      │
│                                                                      │
│   Primary Node                        Secondary Node                 │
│   ┌─────────────────┐                ┌─────────────────┐            │
│   │    TrapNinja    │◄──Heartbeat───►│    TrapNinja    │            │
│   │                 │    (1s TCP)    │                 │            │
│   │  State: PRIMARY │                │  State: SECONDARY│            │
│   │  Forwarding: ON │                │  Forwarding: OFF│            │
│   └────────┬────────┘                └────────┬────────┘            │
│            │                                  │                      │
│            ▼                                  ▼                      │
│      Forwards Traps                    Caches Traps                  │
│     to Destinations                  (for failover replay)            │
│                                                                      │
└─────────────────────────────────────────────────────────────────────┘
```

## Quick Setup

Before starting either node, provision the same random `shared_secret` of at
least 32 UTF-8 bytes and the TLS certificate/key/CA paths in each node's
`/etc/trapninja/ha_config.json`. `ha configure` sets the role and peer but does
not provision transport credentials. If explicitly opting out of encryption,
set `tls_enabled` to `false` on both nodes and retain the shared secret; see
[Authenticated HA Channel](#authenticated-ha-channel).

### Primary Node

```bash
# Configure as primary
trapninja ha configure --mode primary --peer 192.168.1.102 --priority 150

# Start service
trapninja daemon start
```

### Secondary Node

```bash
# Configure as secondary
trapninja ha configure --mode secondary --peer 192.168.1.101 --priority 100

# Start service
trapninja daemon start
```

### Verify HA Status

```bash
# Check status on both nodes
trapninja ha status
```

Illustrative status summary on PRIMARY (actual CLI formatting differs):
```
HA Status: primary
Forwarding: True
Peer: 192.168.1.102:60006
Peer Status: CONNECTED
Last Heartbeat: 1s ago
```

Illustrative status summary on SECONDARY:
```
HA Status: secondary
Forwarding: False
Peer: 192.168.1.101:60006
Peer Status: CONNECTED
Last Heartbeat: 1s ago
```

## Configuration

### Configuration File

Production location: `/etc/trapninja/ha_config.json` (or the selected config
directory). The shipped `src/config/` templates use port 8162; the runtime
default and generic examples below use 60006. Configure both peers consistently.

```json
{
    "enabled": true,
    "mode": "primary",
    "peer_host": "192.168.1.102",
    "peer_port": 60006,
    "listen_port": 60006,
    "listen_address": "0.0.0.0",
    "priority": 150,
    "heartbeat_interval": 1.0,
    "heartbeat_timeout": 3.0,
    "failover_delay": 2.0,
    "shared_secret": "GENERATE_A_RANDOM_SECRET_OF_AT_LEAST_32_BYTES",
    "tls_enabled": true,
    "tls_cert_file": "/etc/trapninja/ha/node-cert.pem",
    "tls_key_file": "/etc/trapninja/ha/node-key.pem",
    "tls_ca_file": "/etc/trapninja/ha/cluster-ca.pem",
    "auto_failback": false
}
```

### Configuration Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | bool | false | Enable HA functionality |
| `mode` | string | "primary" | Role: "primary" or "secondary" |
| `peer_host` | string | - | IP address of peer node |
| `peer_port` | int | 60006 | TCP port for HA communication |
| `listen_port` | int | 60006 | Local TCP port for HA |
| `listen_address` | string | "0.0.0.0" | IP address to bind HA listener (CWE-284) |
| `priority` | int | 100 | Election priority (higher wins) |
| `heartbeat_interval` | float | 1.0 | Seconds between heartbeats |
| `heartbeat_timeout` | float | 3.0 | Seconds before peer is considered dead |
| `failover_delay` | float | 2.0 | Delay before assuming PRIMARY role |
| `shared_secret` | string | - | Shared HMAC key; required for HA and must be at least 32 UTF-8 bytes |
| `tls_enabled` | bool | true | Encrypt HA and config-sync traffic with TLS 1.3; disabling requires an isolated management network |
| `tls_cert_file` | string | - | Local TLS certificate chain, signed by the cluster CA |
| `tls_key_file` | string | - | Local TLS private key; protect it from non-root access |
| `tls_ca_file` | string | - | CA certificate used to verify peer certificates |
| `auto_failback` | bool | false | Automatically return to SECONDARY when original PRIMARY returns |

### Authenticated HA Channel

When HA is enabled, both nodes require a shared secret of at least 32 UTF-8
bytes. TLS 1.3 mutual authentication is enabled by default. When TLS is
enabled, the local certificate and private
key must be valid; each peer certificate must chain to the configured CA, and
the peer certificate subject alternative name must match the configured
`peer_host`. Keep the private key readable only by the TrapNinja service
account. Provision the same high-entropy `shared_secret` securely on both
nodes; it is never logged.

All native HA messages and JSON config-sync requests and responses are
authenticated with HMAC-SHA-256. Sequence numbers are checked to reject
duplicates and stale replays. The transport uses bounded, length-prefixed
messages so the receiver does not dispatch unauthenticated or incomplete data.

The shared secret is mandatory whenever HA is enabled; TLS files are mandatory
when `tls_enabled` is true. TrapNinja 0.8.8 peers cannot communicate with
the authenticated transport. Provision the certificates and secret on both
nodes, then upgrade/restart both nodes as a coordinated change. Do not leave a
mixed-version pair running.

#### Temporarily Disabling TLS

Set `"tls_enabled": false` in `/etc/trapninja/ha_config.json` on **both** peers
and coordinate their restart. This is a configuration option, not a legacy
CLI flag. Certificate paths need not be configured in this mode.

Disabling TLS leaves HA and config-sync traffic unencrypted: HMAC authenticates
messages but does not hide their contents. Use only on an isolated management
network with firewall access limited to the peer. Startup logs a WARNING.
HMAC-SHA-256, replay protection, bounded framing, and the shared secret remain
mandatory. This is not an SNMP standards exception and does not alter SNMP
algorithm support.

To enable TLS, provision the certificates and CA, set `"tls_enabled": true`
on both peers, then coordinate their restart. No automatic downgrade occurs
if certificates are missing/invalid or TLS negotiation fails. Changing the
setting requires a restart; mismatched settings cannot communicate.

`trapninja config validate` performs general configuration checks but does not
fully exercise `HAConfig.validate_transport_security()` or certificate loading.
An apparently successful result is not proof that HA transport is ready.
Cluster startup separately enforces the shared-secret/TLS requirements before
opening its HA listener; review startup errors and peer connectivity on both nodes.

## HA States

| State | Forwarding | Description |
|-------|------------|-------------|
| PRIMARY | Yes | Active node, forwards all traps |
| SECONDARY | No | Standby node, drops traps |
| STANDALONE | Yes | No HA configured, forwards all traps |
| INITIALIZING | No | Starting up, determining role |
| FAILOVER | No | Transitioning between states |
| SPLIT_BRAIN | No | Both nodes detected as primary |
| ERROR | No | Error condition, manual intervention needed |

## Failover Scenarios

### Automatic Failover

When the PRIMARY node fails:

1. SECONDARY detects missed heartbeats (3+ seconds)
2. SECONDARY waits `failover_delay` (2 seconds)
3. SECONDARY promotes itself to PRIMARY
4. SECONDARY begins forwarding traps
5. **Gap detection**: Check for missed traps during failover
6. **Auto-replay**: Replay any missed traps from cache
7. With the defaults, the timeout plus failover delay is about 5 seconds,
   plus heartbeat scheduling and transport latency. Sub-3-second failover is
   a deployment target, not a guarantee of this default configuration.

#### Recovering Cached Traps with Failover Replay

With a working local cache, TrapNinja attempts to replay retained traps from
the failover window. Cache availability, retention, receive-path coverage and
replay success must be verified; this is not an unconditional zero-loss guarantee.

```
Timeline with Failover Replay:
  T=0:00:00  Primary forwarding (last trap at T=0:00:00)
  T=0:00:03  Primary fails
  T=0:00:06  Secondary detects failure
  T=0:00:08  Secondary becomes PRIMARY
  T=0:00:08  Gap detected: ~5 seconds
  T=0:00:09  Auto-replay: 100-500 traps from cache
  T=0:00:10  Normal operation resumes
  
  Intended result: recover retained traps from the failover gap
```

See [FAILOVER_REPLAY.md](FAILOVER_REPLAY.md) for detailed configuration.

### Manual Failover (Maintenance)

For planned maintenance on the PRIMARY:

```bash
# On PRIMARY - demote to secondary
trapninja ha demote

# On SECONDARY - promote to primary
trapninja ha promote
```

Or use force failover:

```bash
# Trigger immediate failover
trapninja ha force-failover
```

### Failback

When the original PRIMARY returns:

**With `auto_failback: false` (default, recommended):**
- Original PRIMARY stays as SECONDARY
- Manual intervention required to restore original roles
- Prevents "ping-pong" scenarios

**With `auto_failback: true`:**
- Original PRIMARY automatically resumes PRIMARY role
- Current PRIMARY demotes to SECONDARY
- Brief interruption during transition

### Split-Brain Handling

If both nodes believe they are PRIMARY:

1. Split-brain detected via heartbeat messages
2. The handler sets the split-brain detection flag; it does not necessarily
   transition through the `SPLIT_BRAIN` enum state
3. Lower priority yields; at equal priority, the later-started node yields
4. The yielding node demotes to SECONDARY; the winner remains PRIMARY
5. Manual override can prevent yielding. Network partitions cannot be fenced
   by peer heartbeats alone; use the approved incident procedure and verify
   only one node forwards

## Firewall Requirements

| Port | Protocol | Direction | Purpose |
|------|----------|-----------|---------|
| 60006 | TCP | Bidirectional | HA heartbeat and state sync |
| 162 | UDP | Inbound | SNMP trap reception |

```bash
# Example firewall rules (firewalld)
firewall-cmd --permanent --add-port=60006/tcp
firewall-cmd --permanent --add-port=162/udp
firewall-cmd --reload
```

## Monitoring

### Prometheus Metrics

HA-related metrics written to the Prometheus textfile (not a built-in HTTP
endpoint). Some gauges are emitted only when HA is enabled:

| Metric | Type | Description |
|--------|------|-------------|
| `trapninja_ha_enabled` | Gauge | Whether HA is enabled |
| `trapninja_ha_is_primary` | Gauge | Node is PRIMARY |
| `trapninja_ha_is_forwarding` | Gauge | Forwarding enabled (1=yes, 0=no) |
| `trapninja_ha_peer_connected` | Gauge | Peer connection status |
| `trapninja_ha_failover_count` | Counter | Failover count from HA status, when supplied |
| `trapninja_ha_blocked_total` | Counter | Traps blocked by the local HA gate |

### Log Messages

Examples of message text emitted by the cluster (prefixes depend on logging):

```
WARNING - Peer timeout (...s)
INFO    - Peer timeout - claiming PRIMARY
INFO    - Completing failover to PRIMARY
ERROR   - SPLIT-BRAIN detected!
WARNING - Yielding in split-brain (lower priority)
```

## CLI Commands

### Configuration

```bash
# Configure HA as primary
trapninja ha configure --mode primary --peer 192.168.1.102 --priority 150

# Configure HA as secondary
trapninja ha configure --mode secondary --peer 192.168.1.101 --priority 100

# Configure with custom ports
trapninja ha configure --mode primary --peer 192.168.1.102 \
   --peer-port 60006 --listen-port 60006
```

### Status and Control

```bash
# Show HA status
trapninja ha status

# Manual promotion to PRIMARY
trapninja ha promote

# Force promotion (without peer coordination)
trapninja ha promote --force

# Manual demotion to SECONDARY
trapninja ha demote

# Force failover (for maintenance)
trapninja ha force-failover

# Disable HA
trapninja ha disable

# Show HA help
trapninja ha help
```

## Troubleshooting

### Secondary Forwarding When It Shouldn't

**Symptom**: Secondary node forwards traps despite showing SECONDARY state.

**Cause**: HA check not being executed at packet processing time.

**Verification**:
```bash
# Check ha_blocked counter - should increment on SECONDARY
grep trapninja_ha_blocked_total /var/log/trapninja/metrics/trapninja_metrics.prom
```

**Action**: Verify the running version and both live roles. Treat simultaneous
forwarding as an incident; do not assume an old version label explains it.

### Heartbeat Failures

**Symptom**: Frequent failovers, peer shown as disconnected.

**Checks**:
1. Firewall allowing TCP port 60006
2. Network connectivity between nodes
3. Correct peer IP in configuration
4. Matching TLS settings, valid peer certificates and identical shared secrets

```bash
# Test connectivity
nc -vz <peer_ip> 60006

# Check firewall
firewall-cmd --list-ports
```

### Split-Brain Condition

**Symptom**: Both nodes in SPLIT_BRAIN state, no forwarding.

**Cause**: Network partition or heartbeat issues.

**Resolution**:
1. Check network connectivity
2. Manually demote one node: `trapninja ha demote`
3. Verify only one PRIMARY exists

### HA State Not Persisting

**Symptom**: Node reverts to wrong state after restart.

**Checks**:
1. Configuration file permissions
2. Disk space for config directory
3. Check config file after restart

```bash
# Validate JSON without printing the shared secret or other configuration values
python3.12 -m json.tool /etc/trapninja/ha_config.json > /dev/null
```

### High ha_blocked Counter on Primary

**Symptom**: PRIMARY node shows high ha_blocked count.

**Cause**: May indicate brief periods where HA thought it was SECONDARY.

**Investigation**:
```bash
# Check logs for state transitions
grep -Ei "PRIMARY|SECONDARY|failover|peer|forwarding" /var/log/trapninja/trapninja.log | tail -50
```

## Configuration Synchronization

TrapNinja HA includes automatic configuration synchronization between Primary and Secondary nodes. This feature keeps shared configurations (destinations, block lists, redirection rules) in sync without requiring Redis.

### How It Works

1. **Heartbeat Checksums**: Each heartbeat includes a checksum of shared configurations
2. **Automatic Detection**: If checksums differ for 3+ heartbeats, sync is triggered
3. **Push on Change**: Config changes on Primary are automatically pushed to Secondary
4. **Primary-Authoritative**: Primary is the single source of truth

### Synchronized Configurations

- `destinations.json` - Trap forwarding destinations
- `blocked_ips.json` - Blocked source IPs
- `blocked_traps.json` - Blocked trap OIDs
- `redirected_ips.json` - IP-based redirection rules
- `redirected_oids.json` - OID-based redirection rules
- `redirected_destinations.json` - Redirection destination groups

### NOT Synchronized (Server-Specific)

- `ha_config.json` - Different on each node (mode, peer, priority)
- `listen_ports.json` - May differ for testing
- `cache_config.json` - Cache may not be on all servers

### Config Sync Commands

```bash
# Show sync status
trapninja sync status

# Trigger manual sync
trapninja sync now

# Force sync (ignore checksums)
trapninja sync now --force
```

### Making Config Changes

1. **Always modify on Primary**: Changes should be made on the Primary server
2. **Automatic propagation**: Changes are automatically pushed to Secondary
3. **Verify sync**: Use `trapninja sync status` to confirm propagation

For detailed config sync documentation, see [CONFIG_SYNC.md](CONFIG_SYNC.md).

## Upgrade Compatibility

The authenticated TLS 1.3 transport and length-prefixed HA wire format in
version 0.9.0 are incompatible with version 0.8.8 and earlier. Mixed-version
HA operation is not supported. Provision the certificate, CA, and shared
secret on both nodes, then coordinate the deployment and restart of both
nodes. Confirm that both peers report connected before returning the pair to
normal operation.

Authentication failures are logged as rejected HA messages. Check that both
nodes use the same high-entropy shared secret, certificates chain to the
configured CA, and each certificate SAN matches the other node's `peer_host`.

---

## Best Practices

### Deployment

1. **Use identical configurations** on both nodes (except mode and priority)
2. **Set distinct priorities** - PRIMARY should have higher priority
3. **Use shared secret** for production deployments
4. **Test failover** before production deployment
5. **Monitor ha_blocked metric** to verify SECONDARY isn't leaking traps
6. **Set explicit listen_address** - Bind HA listener to specific IP for security (CWE-284)

### Network

1. **Dedicated HA network** - Use separate VLAN if possible
2. **Low latency** - Keep nodes in same datacenter or low-latency link
3. **Redundant network paths** - Avoid single point of failure

### Operations

1. **Use manual failover** for planned maintenance
2. **Disable auto_failback** to prevent ping-pong scenarios
3. **Monitor both nodes** with alerting on state changes
4. **Test failover regularly** as part of DR testing

## Example Configurations

### Primary Node (`ha_config.json`)

```json
{
    "enabled": true,
    "mode": "primary",
    "peer_host": "192.168.1.102",
    "peer_port": 60006,
    "listen_port": 60006,
    "listen_address": "192.168.1.101",
    "priority": 150,
    "heartbeat_interval": 1.0,
    "heartbeat_timeout": 3.0,
    "failover_delay": 2.0,
    "shared_secret": "PROVISION_THE_SAME_RANDOM_SECRET_OF_AT_LEAST_32_BYTES",
    "tls_enabled": true,
    "tls_cert_file": "/etc/trapninja/ha/node-cert.pem",
    "tls_key_file": "/etc/trapninja/ha/node-key.pem",
    "tls_ca_file": "/etc/trapninja/ha/cluster-ca.pem",
    "auto_failback": false
}
```

### Secondary Node (`ha_config.json`)

```json
{
    "enabled": true,
    "mode": "secondary",
    "peer_host": "192.168.1.101",
   "peer_port": 60006,
   "listen_port": 60006,
    "listen_address": "192.168.1.102",
    "priority": 100,
    "heartbeat_interval": 1.0,
    "heartbeat_timeout": 3.0,
    "failover_delay": 2.0,
    "shared_secret": "PROVISION_THE_SAME_RANDOM_SECRET_OF_AT_LEAST_32_BYTES",
    "tls_enabled": true,
    "tls_cert_file": "/etc/trapninja/ha/node-cert.pem",
    "tls_key_file": "/etc/trapninja/ha/node-key.pem",
    "tls_ca_file": "/etc/trapninja/ha/cluster-ca.pem",
    "auto_failback": false
}
```

---

**Last Updated**: 2026-11-16
