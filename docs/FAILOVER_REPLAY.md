# TrapNinja Failover Replay System

TrapNinja has two distinct replay paths: HA promotion triggers a best-effort
replay from the promoted node's configured cache, while the `failover` CLI
uses a separate Redis-backed tracking manager. Neither path guarantees
zero trap loss.

**Container deployment limitation:** The current image has caching disabled
and no Python Redis client. Redis-backed automatic/CLI replay described here
requires a separately reviewed and qualified image/profile. Container restart
or HA promotion does not restore missing cache data or in-memory queues.
Native HA forwarding remains independent of Redis. See
[CACHE.md](CACHE.md) and [CONTAINER.md](CONTAINER.md).

## Overview

During HA promotion, traps may not be forwarded for a short interval. The
duration depends on heartbeat and promotion settings; this timeline is
illustrative, not a measured failover guarantee:

```
Timeline:
  T=0:00:00  Primary forwarding normally
  T=0:00:05  Primary fails
  T=0:00:05  Heartbeat timeout begins
  T=0:00:08  Secondary detects failure (3 second timeout)
  T=0:00:09  Secondary completes promotion to Primary
  T=0:00:09  Secondary starts forwarding
  
  GAP: 0:00:05 to 0:00:09 (4 seconds of potential trap loss)
```

The HA promotion path attempts to reduce the gap by:

1. Recording the last known peer heartbeat as the start of the gap
2. Querying the promoted node's configured cache for the resulting time window
3. Replaying available entries at a fixed rate

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        FAILOVER REPLAY ARCHITECTURE                          │
│                                                                              │
│   Primary Node                              Secondary Node                   │
│   ┌─────────────────────────┐              ┌─────────────────────────┐      │
│   │  1. Cache traps if      │              │                         │      │
│   │     configured          │              │  Configured Cache       │      │
│   │  2. Forward traps       │              │  └─ Trap Streams        │      │
│   └─────────────────────────┘              └─────────────────────────┘      │
│                                                        │                     │
│                 Primary Fails ──────────────────────────                    │
│                                                        ▼                     │
│                                            ┌─────────────────────────┐      │
│                                            │  On Become PRIMARY:     │      │
│                                            │  1. Use last peer       │      │
│                                            │     heartbeat as start  │      │
│                                            │  2. Bound gap window    │      │
│                                            │  3. Query cache         │      │
│                                            │  4. Replay traps        │      │
│                                            └─────────────────────────┘      │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Configuration

The `failover_replay` section configures the separate CLI tracking/replay
manager. It does **not** configure the automatic replay invoked during HA
promotion, which uses a heartbeat-derived window, skips gaps under one
second, caps the window at 300 seconds, and uses a fixed 2,000 traps/second
rate.

**File: `/etc/trapninja/cache_config.json`**

```json
{
  "enabled": true,
  "host": "localhost",
  "port": 6379,
  "retention_hours": 2.0,
  "trim_interval_seconds": 60,
  
  "failover_replay": {
    "enabled": true,
    "min_gap_seconds": 1.0,
    "max_gap_seconds": 300.0,
    "replay_rate_limit": 2000,
    "replay_delay_seconds": 1.0,
    "buffer_seconds": 0.5,
    "replay_in_background": true,
    "mark_replayed_traps": false
  }
}
```

### Configuration Options

| Option | Default | Description |
|--------|---------|-------------|
| `enabled` | `true` | Enable the CLI failover manager's replay operations |
| `min_gap_seconds` | `1.0` | Minimum gap to trigger replay (ignore smaller gaps) |
| `max_gap_seconds` | `300.0` | Maximum gap to replay (caps the window at 5 minutes) |
| `replay_rate_limit` | `2000` | Traps per second during replay |
| `replay_delay_seconds` | `1.0` | Delay after becoming PRIMARY before checking gaps |
| `buffer_seconds` | `0.5` | Extra time added to gap start (safety margin) |
| `replay_in_background` | `true` | Run replay in background thread |
| `mark_replayed_traps` | `false` | Add marker to replayed traps (for debugging) |

## CLI Commands

These values apply to the CLI manager only; automatic HA replay does not
consume these thresholds or rate settings. The CLI manager's timestamp
tracker is not updated by the packet-forwarding call sites, so its status and
gap detection must not be interpreted as a live record of forwarded traps.

### View Status

```bash
# Show failover replay status
trapninja failover status
```

The command reports state from the CLI tracking manager. Its timestamps may
be absent or stale because the forwarding pipeline does not currently update
that tracker.

### Detect Gaps

Query the CLI tracking manager. Because it is not updated by the forwarding
path, its output is illustrative and may be empty or stale:

```bash
# Detect current forwarding gaps
trapninja failover detect
```

Output:
```
Gap Detection Analysis
======================================================================
Current time: 2025-01-15 14:35:22

No gaps detected - all destinations up to date

Last Forwarded Timestamps:
  Destination                       Age     Timestamp
  ------------------------------------------------------------
  default                       0.5 seconds     14:35:21
  comarch_prod                  0.8 seconds     14:35:21
```

Or if gaps are detected:

`comarch_prod` is an illustrative destination tag, not a production server name.

```
Detected 2 gap(s):

Gap: comarch_prod
  Time range: 14:32:15 to 14:35:22
  Duration: 187.0 seconds
  Estimated traps: 4,532
  Last active node: a1b2c3d4...

Gap: default
  Time range: 14:33:01 to 14:35:22
  Duration: 141.0 seconds
  Estimated traps: 2,847

Summary:
  Total gaps: 2
  Total gap duration: 328.0s
  Estimated traps to replay: 7,379
  Estimated replay time: 3.7 seconds

To replay these gaps, use: trapninja failover replay
```

### Manual Replay

Trigger a manual replay for detected gaps or a specific time window:

```bash
# Ask the CLI tracker to detect and replay gaps (tracking may be empty/stale)
trapninja failover replay --destination detect

# Replay specific destination and time window
trapninja failover replay --destination default \
    --from "-5m" --to "now" --rate-limit 2000

# Dry run to preview
trapninja failover replay --destination detect --dry-run

```

### Show Help

```bash
trapninja failover help
```

## How It Works

### CLI Tracker and Gap Detection

The CLI manager can read timestamps from Redis and apply its configured
minimum/maximum gap thresholds. Its tracker batches writes, but the
forwarding path does not currently call `update_last_forwarded()`. Therefore
the CLI `detect` result is not a reliable live forwarding-gap signal.

### Automatic HA-Promotion Replay

When the HA cluster promotes a secondary, `ha/cluster.py` uses the last
peer-heartbeat time as the window start, skips windows shorter than one
second, caps longer windows at 300 seconds, and replays cached destinations
at 2,000 traps/second. Missing cache data, Redis errors, and replay failures
can leave traps unrecovered.

## Integration with HA

The failover replay integrates automatically with the HA cluster:

Automatic HA-promotion sequence:

1. **Normal Operation**: Primary node forwards traps, updating timestamps
2. **Failure Detection**: Secondary detects Primary failure via heartbeat timeout
3. **Failover Initiated**: Secondary starts promotion to PRIMARY
4. **Failover Complete**: Secondary becomes PRIMARY, forwarding enabled
5. **Gap Check**: HA cluster uses the last peer heartbeat time
6. **Replay Attempt**: The promoted node queries its configured cache
7. **Resume Normal**: Replay is best-effort; normal forwarding continues

## Requirements

For the HA replay attempt to find entries:

1. Caching must be enabled and available on the promoted node.
2. Its configured cache must contain entries for the relevant time window.
3. Retention must cover the gap.

### Shared Redis Configuration

Both HA nodes should point to the same Redis server:

**Primary Node (`cache_config.json`):**
```json
{
  "enabled": true,
  "host": "redis.internal.example.com",
  "port": 6379
}
```

**Secondary Node (`cache_config.json`):**
```json
{
  "enabled": true,
  "host": "redis.internal.example.com",
  "port": 6379
}
```

### Redis Memory Sizing

The CLI tracker adds Redis keys for explicit timestamp/heartbeat operations.
The figures below are rough estimates, not measured capacity requirements:

| Data Type | Size per Destination |
|-----------|---------------------|
| Last forwarded timestamp | ~100 bytes |
| Node heartbeat | ~50 bytes |
| Tracker fields/metadata | Workload-dependent |

Plan for workload-dependent overhead and measure it in the target Redis
deployment.

## Troubleshooting

### No Timestamps Found

```
No forwarding timestamps found in Redis
```

**Causes:**
- The CLI tracker has not received explicit timestamp updates
- Redis connection issues

**Solutions:**
1. Verify Redis connectivity: `redis-cli ping`
2. Do not expect live forwarding timestamps; the forwarding path does not
   currently update the CLI tracker.

### Gap Too Large

```
Gap for default (450.0s) exceeds maximum (300.0s) - capping replay window
```

**Causes:**
- Prolonged outage exceeding max_gap_seconds
- System was down longer than expected

**Solutions:**
1. Use manual replay for larger windows:
   ```bash
   trapninja cache replay --destination default --from "-10m" --to "now"
   ```
2. Increase `max_gap_seconds` if appropriate

### Replay Too Slow

**Symptoms:**
- Replay taking longer than expected
- Destination being overwhelmed

**Solutions:**
1. Reduce `replay_rate_limit`
2. Check Redis latency
3. Verify network to destinations

### Redis Keys

Failover replay uses these Redis keys:

| Key Pattern | Purpose |
|-------------|---------|
| `trapninja:failover:last_forwarded:{dest}` | Last forwarded timestamp per destination |
| `trapninja:failover:node:{instance_id}` | Node heartbeat |
| `trapninja:failover:active_node` | Currently active node |
| `trapninja:failover:stats:{dest}:{bucket}` | Forwarding rate statistics |

To inspect:
```bash
redis-cli keys "trapninja:failover:*"
redis-cli hgetall "trapninja:failover:last_forwarded:default"
```

## Best Practices

1. **Use Shared Redis When Needed**: A shared instance provides common cache
   visibility, but HA-promotion replay queries the promoted node's configured
   cache and does not guarantee recovery.
2. **Set Appropriate Thresholds**: 
   - `min_gap_seconds`: 1-2 seconds (ignore tiny gaps)
   - `max_gap_seconds`: 5 minutes (prevent runaway replays)
3. **Match Rate Limits**: `replay_rate_limit` should match or be slightly higher than your typical trap rate
4. **Test Before Production**: Validate cache replay against representative
   entries with `--dry-run`; CLI gap detection is not a live forwarding record.
5. **Monitor CLI Tracker State**: `trapninja failover status` reports the
   separate CLI manager, not HA-promotion replay history.

## Metrics

The failover replay metrics listed in earlier versions of this guide are not
exported. The main metrics exporter provides `trapninja_ha_failover_count`;
see [METRICS.md](METRICS.md) for the implemented metric families.

---

**Last Updated**: 2025-01-09
