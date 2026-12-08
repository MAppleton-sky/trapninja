# TrapNinja Granular Statistics Guide

This document covers TrapNinja's granular statistics system for tracking per-IP, per-OID, and per-destination trap metrics.

## Overview

In the container deployment, run statistics commands through the host CLI
wrapper so they query the daemon's container-local control socket. Live
statistics remain per-node and in memory; container recreation resets them.
Persistent JSON/Prometheus files are exported snapshots, not restored live
state. Their directory follows the metrics exporter configuration, normally
the host-mounted `/opt/metrics`; default-path examples below must be adjusted
to `trapninja metrics config`. See [METRICS.md](METRICS.md).

The granular statistics system provides detailed tracking beyond the aggregate metrics:

| Metric Type | What It Tracks | Use Case |
|-------------|----------------|----------|
| **Per-IP** | Volume, rate, OIDs, destinations | Identify noisy sources, troubleshoot devices |
| **Per-OID** | Volume, rate, source IPs | Understand alarm types, spot patterns |
| **Per-Destination** | Forwards, success rate, sources | Monitor forwarding health |

### SNMPv3 Support

As of v0.7.15, decrypted SNMPv3 traps are **routed through the standard v2c processing pipeline**. When an SNMPv3 trap is successfully decrypted and converted to v2c format:

1. The converted v2c payload is processed exactly like a native v2c trap
2. OID-based blocking rules are applied (same as v2c)
3. OID-based redirection rules are applied (same as v2c)
4. IP-based redirection rules are applied (same as v2c)
5. The OID is extracted and recorded in granular statistics

This unified processing ensures consistent behavior - blocking/redirection rules work identically for both native v2c and decrypted v3 traps.

**Example:** If you block OID `1.3.6.1.4.1.9.9.41.2.0.1`, it will be blocked whether it arrives as v2c or encrypted v3.

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                        Packet Processing Pipeline                         │
├──────────────────────────────────────────────────────────────────────────┤
│  Packet Received                                                          │
│       │                                                                   │
│       ▼                                                                   │
│  ┌─────────────────┐                                                      │
│  │ Extract Source  │ ──────────────────────┐                              │
│  │ IP and OID      │                       │                              │
│  └─────────────────┘                       │                              │
│       │                                    │                              │
│       ▼                                    ▼                              │
│  ┌─────────────────┐            ┌─────────────────────┐                   │
│  │ Filtering       │            │ GranularStatsCollector                  │
│  │ & Forwarding    │            │  ├─ IPStats (LRU)   │                   │
│  └─────────────────┘            │  ├─ OIDStats (LRU)  │                   │
│       │                         │  └─ DestStats       │                   │
│       ▼                         └─────────────────────┘                   │
│  Forward to                            │                                  │
│  Destinations                          ▼                                  │
│                                 ┌─────────────────────┐                   │
│                                 │  File Export        │                   │
│                                 │  .prom / .json      │                   │
│                                 └─────────────────────┘                   │
└──────────────────────────────────────────────────────────────────────────┘
```

## Enabling Granular Statistics

Granular statistics are **automatically enabled** when TrapNinja starts (v0.7.0+).

## CLI Commands

### Summary

```bash
# Overall statistics summary
trapninja stats summary

# JSON output (global options precede the command category)
trapninja --json stats summary
```

Example output:
```
============================================================
  TrapNinja Granular Statistics Summary
============================================================

TOTALS:
  Total Traps:        1,234,567
  Forwarded:          1,200,000
  Blocked:               30,000
  Redirected:             4,567
  Dropped:                    0

COUNTS:
  Unique IPs:             3,456
  Unique OIDs:              892
  Destinations:               5

RATES:
  Per Second:            166.67
  Per Minute:          10000.00
  Per Hour:           600000.00

MEMORY USAGE:
  IP Tracking:       3456/10000
  OID Tracking:        892/5000

Last Updated: 2025-01-15 14:30:45
```

**Rate Values:**
- `Per Second` - Current rate based on the last 60-second window
- `Per Minute` - Projected rate (per_second × 60)
- `Per Hour` - Projected rate (per_second × 3600)

### Top Source IPs

```bash
# Top 10 by volume (default)
trapninja stats top-ips

# Top 20 by current rate
trapninja stats top-ips -n 20 -s rate

# Top 10 most blocked
trapninja stats top-ips -s blocked

# JSON output
trapninja --json stats top-ips
```

**Sort Options (`-s, --sort`):**
- `total` - Total trap count (default)
- `rate` - Current traps/minute
- `peak` - Highest peak rate ever observed
- `blocked` - Number blocked
- `recent` - Most recently active

**Detail Options:**
- `--sources N` - Number of top source IPs for OID details (default: 10, max: 500)
- `--oids N` - Number of top OIDs for IP details (default: 10, max: 500)

Example output:
```
=== Top 20 Source IPs (sorted by total) ===

  #  IP Address           Total      Fwd      Blk   Rate/min   Last Seen
----------------------------------------------------------------------------------
  1  10.100.1.15          45,231    44,950     281     125.50   2025-01-15 14:30:45
  2  10.100.2.22          38,445    38,445       0      89.20   2025-01-15 14:30:44
  3  10.100.3.8           21,087    20,100     987      45.30   2025-01-15 14:30:43
```

### Top OIDs

```bash
# Top 10 OIDs by volume
trapninja stats top-oids

# Top 50 by rate
trapninja stats top-oids -n 50 -s rate
```

### IP Details

```bash
# Detailed stats for specific IP (shows top 10 OIDs by default)
trapninja stats ip 10.0.0.1

# Show top 50 OIDs from this IP
trapninja stats ip 10.0.0.1 --oids 50

# Export as JSON for further analysis
trapninja --json stats ip 10.0.0.1 --oids 100
```

Shows comprehensive details:
- All counters (total, forwarded, blocked, redirected, dropped)
- Timing (first/last seen, age, idle time)
- Current and peak rates
- Top N OIDs sent from this IP (configurable with `--oids`, default 10, max 500)
- Destination breakdown

### OID Details

> **Note:** The OID query searches **all tracked OIDs** (up to 5,000), not just the top 100 shown by `stats top-oids`. If an OID has been seen but isn't in the top list, it can still be queried directly.

```bash
# Detailed stats for specific OID (shows top 10 sources by default)
trapninja stats oid 1.3.6.1.4.1.9.9.41.2.0.1

# Show top 30 source IPs for this OID
trapninja stats oid 1.3.6.1.4.1.9.9.41.2.0.1 --sources 30

# Export as JSON for further analysis
trapninja --json stats oid 1.3.6.1.4.1.9.9.41.2.0.1 --sources 100
```

Shows comprehensive details:
- All counters
- Timing
- Current and peak rates
- Top N source IPs for this OID (configurable with `--sources`, default 10, max 500)
- Destination breakdown

### Destination Statistics

```bash
trapninja stats destinations
```

Shows statistics for each forwarding destination:
- Total forwards, success/failure counts
- Success rate percentage
- Current rate
- Top source IPs per destination

### Dashboard Export

```bash
# Full dashboard data as JSON
trapninja --json stats dashboard
```

### Export to File

```bash
# Export as JSON
trapninja stats export -f json -o ./stats.json

# Export as Prometheus format
trapninja stats export -f prometheus -o ./stats.prom
```

### Reset Statistics

```bash
trapninja --yes stats reset
```

Resets all granular statistics. Requires `--yes` confirmation.

## Metrics Files

The metrics export worker calls `export_now()` on the granular collector in
the same cycle that exports the main metrics file. This reduces timer drift,
but the two files are written separately and are not an atomic, point-in-time
snapshot.
The default interval is 60 seconds and is controlled by
`metrics_config.json`'s `export_interval_seconds`.

The main metrics exporter writes its `.prom` file atomically; the granular
collector writes `trapninja_granular.prom` directly to the final path. A
node_exporter scrape can therefore observe a partial granular file during an
export. The two files also both emit `trapninja_uptime_seconds` with different
metric types; see [METRICS.md](METRICS.md).

### JSON Format
**Location:** `/var/log/trapninja/metrics/trapninja_granular.json`

### Prometheus Format
**Location:** `/var/log/trapninja/metrics/trapninja_granular.prom`

The export contains only counters and gauges that Grafana/Prometheus **cannot
derive on its own**. Current-rate metrics are intentionally absent — use
`rate()` or `increase()` in Grafana instead.

### What Is and Is Not in This File (v0.8.1+)

As of v0.8.1, the global trap total counters (`trapninja_traps_total`,
`trapninja_traps_forwarded_total`, `trapninja_traps_blocked_total`,
`trapninja_traps_redirected_total`) are **no longer exported here**. They are
the responsibility of `trapninja_metrics.prom` (written by
`metrics/exporter.py`). Removing them from this file prevents Prometheus from
double-counting when node_exporter picks up both `.prom` files.

The internal `_total_*` counters on `GranularStatsCollector` still exist and
are the source of truth read by `metrics/collector.py` — they are simply no
longer written to this file.

### Counter Reset Protection (`_created` timestamps)

Every counter in this file includes a `_created` timestamp line. This tells
Prometheus when the counter was last reset (process start time), preventing
false rate spikes in Grafana after a TrapNinja restart:

```
trapninja_src_ip_traps_total{ip="10.0.0.1"} 45678
trapninja_src_ip_traps_total_created{ip="10.0.0.1"} 1718042400.000
```

All `_created` values within a single process lifetime are identical — they
all reference the same process start timestamp. Only a restart or an explicit
`trapninja stats reset` changes the value.

### Example File Content

```prometheus
# Global gauges (unique source/OID counts)
trapninja_unique_sources 3456
trapninja_unique_oids 892
# Note: trapninja_uptime_seconds is also emitted by trapninja_metrics.prom,
# with a different metric type. See METRICS.md.
trapninja_uptime_seconds 86400

# Per-IP counters (top 50 by volume, with _created timestamps)
trapninja_src_ip_traps_total{ip="10.0.0.1"} 45678
trapninja_src_ip_traps_total_created{ip="10.0.0.1"} 1718042400.000
trapninja_src_ip_blocked_total{ip="10.0.0.2"} 281
trapninja_src_ip_blocked_total_created{ip="10.0.0.2"} 1718042400.000

# Per-IP peak rate gauge (preserves burst data between Prometheus scrapes)
trapninja_src_ip_peak_rate_per_minute{ip="10.0.0.1"} 1450.00

# Per-OID counters (top 50 by volume)
trapninja_oid_traps_total{oid="1.3.6.1.4.1.9.9.41.2.0.1"} 123456
trapninja_oid_traps_total_created{oid="1.3.6.1.4.1.9.9.41.2.0.1"} 1718042400.000
trapninja_oid_blocked_total{oid="1.3.6.1.4.1.9.9.41.2.0.2"} 500
trapninja_oid_blocked_total_created{oid="1.3.6.1.4.1.9.9.41.2.0.2"} 1718042400.000

# Per-OID gauges
trapninja_oid_unique_sources{oid="1.3.6.1.4.1.9.9.41.2.0.1"} 247
trapninja_oid_peak_rate_per_minute{oid="1.3.6.1.4.1.9.9.41.2.0.1"} 3200.00

# Per-destination counters
trapninja_dest_forwards_total{destination="default"} 1200000
trapninja_dest_forwards_total_created{destination="default"} 1718042400.000
trapninja_dest_failures_total{destination="voice"} 12
trapninja_dest_failures_total_created{destination="voice"} 1718042400.000

# IP×OID combination counters (top 100 by volume)
trapninja_src_ip_oid_traps_total{ip="10.0.0.1",oid="1.3.6.1.4.1.9.9.41.2.0.1"} 38000
trapninja_src_ip_oid_traps_total_created{ip="10.0.0.1",oid="1.3.6.1.4.1.9.9.41.2.0.1"} 1718042400.000
```

**Metrics not exported here (use Grafana queries instead):**

| Not in file | Grafana equivalent |
|---|---|
| Global trap totals | In `trapninja_metrics.prom` |
| `trapninja_ip_rate_per_minute` | `rate(trapninja_src_ip_traps_total[2m])` |
| `trapninja_oid_rate_per_minute` | `rate(trapninja_oid_traps_total[2m])` |
| `trapninja_dest_forwards_60s` | `increase(trapninja_dest_forwards_total[60s])` |

## Configuration

### Effective Collector Limits

The daemon does not load `stats_config.json`. At startup it constructs the
collector with fixed defaults; operators cannot change these values through
that file:

| Option | Default | Description |
|--------|---------|-------------|
| `max_ips` | 10000 | Maximum IPs to track (LRU eviction) |
| `max_oids` | 5000 | Maximum OIDs to track |
| `max_destinations` | 100 | Maximum destinations to track |
| `cleanup_interval` | 300 | Seconds between cleanup runs |
| `stale_threshold` | 3600 | Seconds of inactivity before entry is stale |
| `rate_window` | 60 | Seconds for rate calculation window |
| `export_interval` | 60 | Retained by the collector config type; the metrics export worker controls export timing |

## Memory Usage

Approximate memory usage per tracked entity:

| Entity | Memory | At Max Default |
|--------|--------|----------------|
| Per IP | ~2KB | 20MB (10,000 IPs) |
| Per OID | ~1.5KB | 7.5MB (5,000 OIDs) |
| Per Destination | ~1KB | 100KB (100 destinations) |

These are rough per-entity estimates, not a measured total-memory bound.
IP/OID/destination maps have entry limits and LRU eviction; related detail
structures and runtime overhead mean total process memory is not guaranteed
to stay below the sum shown.

## Grafana Integration

**Prometheus scrape config (via node_exporter textfile collector):**

Node_exporter will pick up `.prom` files in the metrics directory. The current
main and granular files both contain `trapninja_uptime_seconds` with different
types, and the granular file is not written atomically. See `METRICS.md`
before scraping both together.

**Sample Grafana queries:**

```promql
# Top sources by total volume
topk(10, trapninja_src_ip_traps_total)

# Current rate per IP (traps/second)
topk(10, rate(trapninja_src_ip_traps_total[2m]))

# Current rate per IP (traps/minute)
topk(10, rate(trapninja_src_ip_traps_total[2m]) * 60)

# OID distribution by volume
topk(10, trapninja_oid_traps_total)

# OID rate (traps/second)
topk(10, rate(trapninja_oid_traps_total[2m]))

# Destination forward rate
rate(trapninja_dest_forwards_total[2m])

# Destination recent trap count (last 60s)
increase(trapninja_dest_forwards_total[60s])

# Peak rates — burst detection (preserves sub-scrape-interval bursts)
topk(10, trapninja_src_ip_peak_rate_per_minute)

# Widespread network events (OID arriving from many sources simultaneously)
topk(5, trapninja_oid_unique_sources)

# Per-IP blocked traps
topk(10, trapninja_src_ip_blocked_total)
```

Use `[2m]` range windows (rather than `[1m]`) in `rate()` queries to ensure
the calculation always spans at least two scrape intervals, which avoids
zero-value artefacts when a scrape is missed.

## Performance Impact

- Statistics recording and per-entity updates happen in packet processing;
  they are not a separate fire-and-forget operation.
- Export and stale-entry cleanup run outside the trap-processing call.
- No benchmark result is documented here; measure overhead under the
  deployment workload.

## Troubleshooting

### Statistics Not Updating

1. Check service is running: `trapninja daemon status`
2. Check for errors: `journalctl -u trapninja | grep -i granular`
3. Verify metrics directory: `ls -la /var/log/trapninja/metrics/`

### High Memory Usage

1. Check limits: `trapninja stats summary`
2. The daemon currently uses fixed collector limits; `stats_config.json` is
   not loaded at startup.
3. Stale-entry cleanup uses the built-in 3600-second threshold.

### Missing IPs/OIDs

Entries are removed after the built-in 3600-second inactivity threshold. This
value is not configurable through `stats_config.json`.

### SNMPv3 OIDs Not Appearing

If decrypted SNMPv3 traps aren't showing in OID statistics:

1. **Check decryption is working:** Look for "SNMPv3 decrypted" in logs:
   ```bash
   journalctl -u trapninja | grep "SNMPv3 decrypted"
   ```

2. **Verify statistics:** Query `trapninja --json stats top-oids` and confirm
   the OID is tracked. There is no dedicated “Extracted trap OID” log message.

3. **Restart after upgrade:** If you upgraded TrapNinja, restart to load new worker code:
   ```bash
   systemctl restart trapninja
   ```

## See Also

- [METRICS.md](METRICS.md) - Aggregate metrics documentation
- [CLI.md](CLI.md) - Full CLI reference
- [ARCHITECTURE.md](ARCHITECTURE.md) - System architecture overview
