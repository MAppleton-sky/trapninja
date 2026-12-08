# TrapNinja Cache System

The TrapNinja cache system provides Redis-based trap buffering with rolling retention, enabling trap replay during monitoring system outages.

## Overview

**Current container profile:** Redis caching is disabled, and the image's
runtime requirements do not include the Python Redis client. The following
sections describe the optional application capability, not an enabled feature
of that image. Adding a server or changing JSON alone is insufficient: build
and qualify a reviewed image dependency profile before enabling it. Do not
install packages into the running container. See [CONTAINER.md](CONTAINER.md).

With host networking, `localhost:6379` refers to the host network namespace.
Redis storage is independently provisioned and is not made persistent by
TrapNinja's mounts. Use approved host repositories for Redis provisioning and
retain Redis 5.0.3 compatibility.

When enabled and Redis is available, the cache stores processed traps in Redis
Streams for a rolling retention window. Operators can request replay for a
time range, but caching and replay do not guarantee recovery of every trap.

### Automatic Caching

Traps are cached during packet processing when caching is enabled:

- Traps routed to default and redirected destinations can be cached
- **All SNMP versions** are supported (v1, v2c, v3)
- Cache writes are synchronous in the packet-processing worker; failures do
  not undo a completed forward
- **Destination-based streams** - traps are stored by destination for targeted replay

```
Normal Operation:
┌─────────────┐     ┌───────────────┐     ┌─────────────┐
│   Network   │────▶│   TrapNinja   │────▶│   Comarch   │
│   Elements  │     │               │     │   Systems   │
└─────────────┘     └───────┬───────┘     └─────────────┘
                            │
                            ▼
                    ┌───────────────┐
                    │  Redis Cache  │
                    │ (configured retention) │
                    └───────────────┘

Replay Operation:
                    ┌───────────────┐
                    │  Redis Cache  │
                    │  Query Time   │
                    │    Window     │
                    └───────┬───────┘
                            │
                            ▼
┌─────────────┐     ┌───────────────┐     ┌─────────────┐
│   Replay    │────▶│   TrapNinja   │────▶│   Comarch   │
│   Engine    │     │  (rate-limit) │     │   Systems   │
└─────────────┘     └───────────────┘     └─────────────┘
```

## Prerequisites

### Redis Installation (RHEL 8)

```bash
# Install Redis from EPEL
sudo dnf install epel-release -y
sudo dnf install redis -y

# Configure Redis
sudo vi /etc/redis.conf
```

Recommended Redis settings:

```conf
# Network - localhost only for security
bind 127.0.0.1
port 6379

# Memory management
maxmemory 4gb
maxmemory-policy noeviction

# Persistence - recover cache after restart
appendonly yes
appendfsync everysec
```

Start Redis:

```bash
sudo systemctl enable --now redis
redis-cli ping  # Should return PONG
```

### Python Redis Package

An enabled cache deployment must include the Redis client in its image build
dependency set. It is absent from the current container profile. The legacy
host installation uses its own deployment package set; neither production
model should install packages at runtime.

TrapNinja targets Redis 5.0.3 semantics. Do not use Redis 6.2+ commands such as
`XTRIM MINID` in operational procedures.

## Configuration

Create `/etc/trapninja/cache_config.json`:

```json
{
  "enabled": true,
  "host": "localhost",
  "port": 6379,
  "password": null,
  "db": 0,
  "retention_hours": 2.0,
  "trim_interval_seconds": 60,
  "key_prefix": "trapninja:buffer",
  "max_entries_per_stream": 1000000
}
```

### Configuration Options

| Option | Default | Description |
|--------|---------|-------------|
| `enabled` | `false` | Enable/disable caching |
| `host` | `localhost` | Redis server hostname |
| `port` | `6379` | Redis server port |
| `password` | `null` | Redis password (if required) |
| `db` | `0` | Redis database number |
| `retention_hours` | `2.0` | Rolling retention window |
| `trim_interval_seconds` | `60` | How often to trim expired entries |
| `key_prefix` | `trapninja:buffer` | Redis key prefix |
| `max_entries_per_stream` | `1000000` | Safety cap per destination |

## CLI Commands

### View Cache Status

Examples below use illustrative `comarch_prod` and `comarch_stage` destination
tags, not production inventory names. Substitute configured tags when using
an approved Redis-enabled profile; the current container profile has no cache.

```bash
trapninja cache status
```

Output:
```
Cache Status
======================================================================
Redis: localhost:6379
Retention: 2.0 hours
Status: Connected

Destination          Entries       Oldest       Newest         Size
----------------------------------------------------------------------
default               32,450     14:32:15     16:32:10      42.3 MB
comarch_prod          8,432     14:33:01     16:32:09      11.2 MB
comarch_stage         4,348     14:35:22     16:32:11       5.8 MB
----------------------------------------------------------------------
Total                45,230                                 59.3 MB
```

### Query Cache (Preview)

```bash
# Query with time range
trapninja cache query --destination comarch_prod --from "14:30" --to "15:45"

# Query with relative time
trapninja cache query --destination default --from "-2h" --to "-1h"
```

Output:
```
Cache Query: comarch_prod
Time window: 2025-01-15 14:30:00 to 2025-01-15 15:45:00
Entries found: 12,847

Top OIDs:
  1.3.6.1.4.1.9.9.41.2.0.1: 4,521
  1.3.6.1.4.1.9.9.41.2.0.2: 4,203
  1.3.6.1.4.1.2636.4.1.1: 2,847

Sample entries (first 20):
Timestamp                Source IP        OID
----------------------------------------------------------------------
2025-01-15T14:30:01.123  10.1.2.3         1.3.6.1.4.1.9.9.41.2.0.1
2025-01-15T14:30:01.456  10.1.2.4         1.3.6.1.4.1.9.9.41.2.0.2
...
```

### Replay Cache

```bash
# Dry run (preview without sending)
trapninja cache replay --destination comarch_prod \
    --from "14:30" --to "15:45" --dry-run

# Actual replay with rate limiting
trapninja cache replay --destination comarch_prod \
    --from "14:30" --to "15:45" --rate-limit 1000

# Replay all destinations
trapninja cache replay --destination all \
    --from "-2h" --to "-1h"

# Replay with OID filter
trapninja cache replay --destination comarch_prod \
    --from "14:30" --to "15:45" \
    --oid-filter "1.3.6.1.4.1.9"

# Replay to custom destination
trapninja cache replay --destination default \
    --from "-1h" --to now --replay-to 10.1.1.100:162

# Skip confirmation prompt (global option precedes the command category) (global option precedes the command category)
trapninja --yes cache replay --destination comarch_prod \
    --from "14:30" --to "15:45"
```

### Clear Cache

```bash
# Clear specific destination
trapninja cache clear --destination comarch_prod

# Clear all cached entries
trapninja cache clear

# Skip confirmation
trapninja --yes cache clear
```

### Cache Help

```bash
trapninja cache help
```

## Time Format Reference

The cache commands support multiple time formats:

| Format | Example | Description |
|--------|---------|-------------|
| Relative hours | `-2h` | 2 hours ago |
| Relative minutes | `-30m` | 30 minutes ago |
| Relative days | `-1d` | 1 day ago |
| Time only | `14:30` | Today at 14:30 |
| Yesterday | `yesterday 14:30` | Yesterday at 14:30 |
| Full datetime | `2025-01-15 14:30` | Specific date and time |

## Memory Sizing Guide

Estimate Redis memory requirements based on your trap volume:

| Trap Rate | Buffer Duration | Estimated Memory |
|-----------|-----------------|------------------|
| 10/sec | 2 hours | 150-250 MB |
| 50/sec | 2 hours | 750 MB - 1.2 GB |
| 100/sec | 2 hours | 1.5 - 2.5 GB |
| 100/sec | 4 hours | 3 - 5 GB |

Approximate sizing formula (actual Redis overhead varies by workload):
```
Memory_MB = (traps_per_second × retention_seconds × avg_trap_bytes × 1.7) / 1,048,576
```

Where:
- `avg_trap_bytes` is typically 1,200-2,000 bytes for telecom traps
- 1.7 is the Redis overhead factor

## Architecture

### Per-Destination Streams

Traps are stored in separate Redis Streams per destination:

```
trapninja:buffer:default        # Default destination traps
trapninja:buffer:comarch_prod   # Illustrative Comarch Prod destination tag
trapninja:buffer:comarch_stage  # Illustrative Comarch Stage destination tag
```

This enables:
- Isolated replay per destination
- Separate per-destination queries under the common retention policy
- Targeted queries

### Entry Structure

Each cached trap contains:

```json
{
  "ts": "2025-01-15T14:32:15.123456",
  "src": "10.1.2.3",
  "oid": "1.3.6.1.4.1.9.9.41.2.0.1",
  "pdu": "<base64 encoded PDU>"
}
```

### Retention Management

A background thread runs every `trim_interval_seconds` to remove entries older
than `retention_hours`; per-stream entry caps also apply. This is not a
guarantee of a fixed total Redis-memory ceiling. Redis 5-compatible trimming
uses `XRANGE` + `XDEL`; the current backend also attempts `XTRIM MINID` and
falls back when that command is unsupported. That attempt conflicts with the
project's no-`XTRIM MINID` compatibility rule and remains an implementation
discrepancy outside this documentation-only change.

## Integration with HA

The cache does not replicate data between independent Redis instances:

- Each node can use its configured cache; independent Redis instances do not
  provide cross-node replay data.
- HA promotion may trigger a best-effort replay from the promoted node's
  configured cache. The result depends on what that cache contains.

### Automatic Failover Replay

Automatic HA replay is best-effort and does not guarantee zero loss:

```
Failover Timeline (with automatic replay):
  T=0:00:00  Primary forwarding
  T=0:00:05  Primary fails
  T=0:00:08  Secondary becomes PRIMARY
  T=0:00:08  Promoted node may query its configured cache for a gap window
  T=0:00:09  Replay outcome depends on cache contents and destination availability
```

See [FAILOVER_REPLAY.md](FAILOVER_REPLAY.md) for detailed configuration.

Recommended HA setup with shared Redis:

```
┌─────────────────┐     ┌─────────────────┐
│ TrapNinja       │     │ TrapNinja       │
│ Primary         │     │ Secondary       │
└────────┬────────┘     └────────┬────────┘
         │                       │
         └───────────┬───────────┘
                     │
              ┌──────┴──────┐
              │    Redis    │
              │   (shared)  │
              └─────────────┘
```

## Troubleshooting

### Cache Not Connecting

```bash
# Check Redis is running
systemctl status redis
redis-cli ping

# Check TrapNinja logs
tail -f /var/log/trapninja/trapninja.log | grep -i cache

# Verify configuration
cat /etc/trapninja/cache_config.json
```

### High Memory Usage

```bash
# Check Redis memory
redis-cli INFO memory | grep used_memory_human

# Check per-stream sizes
redis-cli --scan --pattern 'trapninja:buffer:*' | while read key; do
  echo "$key: $(redis-cli MEMORY USAGE $key) bytes"
done

# Trigger the application's retention trim
trapninja cache trim
```

### Slow Replay Performance

- Increase `--rate-limit` if destination can handle it
- Check network latency to destination
- Verify Redis performance with `redis-cli --latency`

## Best Practices

1. **Size Redis appropriately**: Use the sizing guide above
2. **Monitor Redis memory**: Set alerts at 80% of maxmemory
3. **Test replay before outages**: Verify replay works with `--dry-run`
4. **Document outage procedures**: Include cache replay in runbooks
5. **Regular cache status checks**: Include `trapninja cache status` in monitoring

---

**Last Updated**: 2025-01-09
