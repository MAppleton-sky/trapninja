# Changelog

All notable changes to TrapNinja will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## About Version Numbers

**TrapNinja is currently in BETA (0.x.x versions)**

- **0.x.x versions** indicate pre-release/beta software
- **Breaking changes can occur** between minor versions during beta
- **Version 1.0.0** will be released when the software is production-ready with a stable API
- See the "Road to 1.0.0" section below for our stability goals

---

## [0.13.4] - 2026-12-03

### Fixed

- eBPF kernel socket filter dropped every packet on little-endian hosts: it
  applied `htons()`/`ntohs()` to `load_half()` results, which `BPF_LD_ABS`
  already returns in host byte order. The EtherType check failed and the
  destination port was byte-swapped, so no traps reached userspace once the
  filter was attached to the capture socket in 0.13.2.

## [0.13.3] - 2026-12-03

### Fixed

- Capture no longer drops traps by source port 10162. Re-capture of our own
  forwards is now prevented by direction (libpcap `inbound` in sniff mode,
  `PACKET_OUTGOING` check on the eBPF raw socket), so traps relayed by another
  TrapNinja instance (which sends from `FORWARD_SOURCE_PORT`) are processed.
  Loopback traffic is reported as outgoing by the kernel and is therefore not
  captured by sniff/eBPF mode.

## [0.13.2] - 2026-12-03

### Added

- Container build now installs Python dependencies fresh from the package
  index using `dev/requirements-rhel8-runtime.txt` instead of the committed
  wheelhouse, and records the resolved versions in
  `/opt/trapninja-requirements.freeze` inside the image.

### Changed

- Container deployments now enable `SYS_ADMIN` and `Ulimit=memlock=-1:-1` by
  default (`trapninja_add_sys_admin: true`; static Quadlet updated) so eBPF
  works on RHEL 8 without manual edits. Set it `false` for Scapy-only capture.

### Fixed

- eBPF capture now attaches the socket filter to the AF_PACKET socket that
  packets are read from. Previously the filter was attached to a separate,
  never-read socket, so the kernel did no filtering and Python received every
  IP packet. Only monitored UDP ports (and non-first fragments) now reach
  userspace; the receive buffer is raised to 16 MB (capped by
  `net.core.rmem_max`).
- Removed the `perf_submit` BPF program (it never carried payloads and is
  rejected by the RHEL 8 4.18 verifier) and its event/poll threads.
- Port changes pushed through `update_ebpf_config()` now update the kernel
  filter's ports map instead of being ignored.
- Capture logs state "WITHOUT kernel filtering" when the filter is not
  attached, instead of claiming eBPF acceleration.
- Quadlet template adds `Ulimit=memlock=-1:-1` alongside the optional `SYS_ADMIN`
  capability so eBPF maps can be created on RHEL 8 (`could not open bpf map:
  ports, error: Operation not permitted`).
- Container host prerequisite checks follow symlinks so a dangling
  `/lib/modules/<running-kernel>/build` link fails validation instead of
  passing merely because the link exists.
- Container Quadlets include the host LLVM 17 library subdirectory in
  `LD_LIBRARY_PATH`, allowing RHEL 8.10 BCC to find `libclang-cpp.so.17`
  and `libLLVM-17.so` through the existing read-only host library mount.
- Container image now installs `libpcap`; without it Scapy could not compile
  BPF filters and the packet sniffer failed with "libpcap is not available".

### Added

- Full container deployment support for all CLI commands and features,
  including `trapninja capture start` sessions, HA, replay and cache operations.
  Ansible playbooks for host prerequisites, container deployment and CLI wrapper.
- Container Dockerfile creates tcpdump user (uid/gid 72) to support host-mounted
  tcpdump binary with privilege drops for capture sessions.
- Capture sessions directory `/var/lib/trapninja/captures` mounted read-write
  in Quadlet; `capture_sessions.json` defaults already ship in `src/config`.

### Changed

- HA port defaults: all HA configurations updated from 8162 to 60006 for
  primary/secondary heartbeat, messaging and config sync.
- Expand container documentation: required RHEL host packages and ports,
  capture session requirements, Quadlet usage and key reference, operations,
  upgrade/rollback, SELinux and troubleshooting.
- Quadlet template now accepts `trapninja_captures_dir` deployment variable
  for capture storage location.
- Container host packages playbook now includes `tcpdump` installation.
- Container: add `SETUID`/`SETGID` capabilities and the host `tcpdump` bind
  mount for capture sessions; the CLI wrapper maps `daemon start|stop|restart`
  to systemd, and daemon mode flags are set at deploy time through
  `trapninja_daemon_args` (Quadlet `Exec=`).

### Fixed

- Audit current documentation against CLI parsers, command handlers, config
  consumers and exported metrics. Correct HA security/sync guidance, stale
  commands and API references, deployment paths and unsafe recovery examples.
  Distinguish historical records, proposed interfaces and performance targets
  from implemented behavior; repair documentation navigation and heading links.
- Refresh shipped HA defaults and both role examples with the TLS toggle and
  certificate paths; update role-example deployment paths and subcommands.
- Complete capture/cache examples and ship metrics/diagnostics files using
  existing runtime defaults. Preserve existing deployment-specific values.
- Correct CONTAINER.md port reference: documented HA port now matches
  configured default (60006).
- Label legacy stats/sync and shadow/capture compatibility settings that are
  not read by daemon startup; document the limits without changing runtime wiring.

### Added

#### Capture File Replay Engine
- **Added `trapninja replay` command** for replaying pcap/pcapng capture files
  through the trap processing pipeline (`trapninja replay run <file>`).
- Injects packets into the processing pipeline as if received from the network,
  passing through parsing, filtering, routing, and forwarding.
- **Separate replay metrics** that are NEVER merged with production counters:
  - Ephemeral `trapninja_replay.prom` file created during replay and deleted on exit
  - Metrics: `trapninja_replay_packets_read`, `_injected`, `_skipped`, `_failed`
- **Production safety gate** blocks accidental use against live daemons:
  - Checks for live process via `/var/run/trapninja.pid`
  - Override with `--i-know-this-is-not-production` flag or `TRAPNINJA_REPLAY_ALLOW=1` env var
- **Replay options:**
  - `--replay-realtime` to honour inter-packet timestamps
  - `--replay-count N` for multiple passes (0 = loop forever)
  - `--replay-filter-src IP` to filter by source IP
  - `--replay-dry-run` to parse and count without injection
  - `--replay-summary-json PATH` to write summary to JSON
- Supports SNMPv1, v2c, and v3 traps with version detection for statistics
- Memory-efficient streaming via Scapy PcapReader (handles multi-GB files)
- Documentation added: `docs/REPLAY.md`

---

## [0.13.1] - 2026-11-26

### Fixed

- Require `pyasn1` 0.6.5 or newer to address high-severity quadratic-complexity
  denial-of-service vulnerabilities in BER/DER decoding (GHSA-2qm8-x737-gmw5,
  GHSA-9m75-vc3g-4x39, GHSA-fm9c-5rcf-2q5p and GHSA-mm57-4v3p-rchx).
- Pin the container base image by amd64 digest, exclude runtime configuration
  from the build context and image, and use a versioned Quadlet image tag.

## [0.13.0] - 2026-11-19

### Added

- Managed `replay session <id> --test-profile <path>` binds a verified capture
  to a private run report and immutable lab routing snapshot. Reuses existing
  parsing, OID/IP filtering, routing and forwarding methods in a dedicated
  process without initializing live HA, Redis or production statistics.
- Explicit lab-only destination allowlists cover default, blocked and all
  redirected destinations, with a second check at the send boundary. Managed
  replay has no production safety bypass or implicit production configuration.
- Default 50-trap/second playback and one-second compressed idle gaps, optional
  original timing, bounded repeats, cooperative cancellation and dry-run routing.
  Bounded offline IPv4 fragment assembly rejects incomplete/ambiguous evidence.
- Persistent private JSON/Prometheus run reports distinguish selected/processed
  work, send attempts/failures, cancellation and pending work. UDP send success
  is explicitly not NMS acceptance.
- Authorized captured v3 inputs use source USM authentication followed by the
  existing v3-to-v2c conversion and normal routing. Missing credentials, failed
  authentication/decryption or lossy conversion stop the run without original
  v3 fallback. Fresh v3 output/test-identity regeneration remains deferred.

### Documentation

- Connect named recording/import directly to managed replay; distinguish its
  isolation guarantees from legacy file replay. Correct legacy timing, repeat
  count and regeneration-fallback descriptions.

## [0.12.1] - 2026-11-19

### Fixed

- Stop legacy root-option abbreviation from rejecting hierarchical capture
  `--source` arguments as ambiguous with `--source-filter`/`--sources` on older
  Python 3.12 argparse implementations. Root options now require complete
  names; exact legacy flags and subcommand options remain supported. No new
  legacy aliases or forwarding/HA behavior changes.
- Add regression coverage for repeated/equal-sign capture sources, root-option
  isolation and exact legacy compatibility, verified against CPython 3.12.0's
  argparse as well as the local interpreter.

## [0.12.0] - 2026-11-19

### Added

- Phase 2 named recording catalogue: `capture show` verifies recorded bytes
  and builds bounded offline source/time/version/notification-OID summaries.
  SNMPv1 standard/enterprise-specific OIDs and visible v2c/v3 notifications
  are inspected without credentials; encrypted v3 and fragments remain opaque.
- Portable private uncompressed USTAR export/import with strict schemas,
  bounded member counts/sizes, checksum/index verification, traversal/link/
  extension rejection, private staging and new local import IDs/provenance.
- Local `capture pin`/`unpin`, confirmed `delete` and preview/apply `prune`.
  `retention_days: 0` keeps recordings indefinitely by default. Pruning never
  runs in the background and protects pins, active sessions and failed/
  interrupted evidence; imports age from local import time.
- Hierarchical CLI/JSON support, private archive deployment guidance and
  focused offline workflow/malformed-input regression tests. No forwarding,
  HA, credential-store, replay-runtime or Python-dependency changes.

## [0.11.0] - 2026-11-19

### Added

- Phase 1 named passive recording: `capture start`, `capture stop`,
  `capture status` and `capture list`. The foreground controller owns an
  independent tcpdump child and never changes the forwarding pipeline or HA.
- Validated `capture_sessions.json` defaults/examples: four-hour maximum,
  exact 1 GiB pcap-data budget and 2 GiB free-space reserve, configurable
  interface restrictions, private storage and atomic manifests/checksums.
- Cooperative operator/signal stop, bounded native diagnostics, whole-record
  pcap writes, explicit capture-loss health and independent textfile metrics.
  SNMPv1/v2c/v3 bytes are recorded unchanged without credentials/decryption.
- Archive management, indexing, fragment-aware replay and safe lab-profile/v3
  regeneration remain later phases; production use requires RHEL capture/load
  qualification and managed systemd supervision.

---

## [0.10.0] - 2026-11-13

### Added

- Add the HA `tls_enabled` configuration toggle (default `true`). Explicitly
  disabling TLS permits unencrypted HA/config-sync traffic on an isolated
  management network and logs a startup warning. Shared-secret HMAC,
  sequence replay protection, and bounded framing remain mandatory.
- Require certificate paths only when TLS is enabled. TLS failures never
  automatically downgrade to plaintext; both peers must use the same setting
  and be restarted together.

## [0.9.0] - 2026-11-13

### Security

- Authenticate HA native and JSON config-sync messages with HMAC-SHA-256,
  require TLS 1.3 mutual authentication, and reject duplicate/stale sequences
  before dispatch.
- Require the HA TLS certificate, private key, CA, and shared secret before
  starting an enabled HA listener. HA 0.9.0 wire/configuration is incompatible
  with 0.8.8; upgrade both nodes together.
- Reject the `3DES` privacy selection, which previously invoked DES rather than
  triple-DES. Preserve RFC 3414 DES and RFC 3826 AES support and document the
  legacy DES compatibility exception.
- Replace non-SNMP HA config-drift MD5 checksums with SHA-256.
- Restrict synchronized config writes to the shared-file allowlist to prevent
  paths supplied by a peer from escaping the config directory.

### Fixed

- Fail fast on malformed HA configuration instead of silently substituting
  defaults that could disable HA.

## [0.8.8] - 2026-10-26

### Fixed

- Resolve and allowlist config paths before opening them, blocking traversal
  and symlink escapes for configuration reads and writes.

---

## [0.8.7] - 2026-10-26

### Fixed

- Validate config paths against the configured directory and allowlisted filenames
  before loading or writing JSON, rejecting traversal and symlink escapes.

---

## [0.8.6] - 2026-10-26

### Fixed

- `trapninja daemon status` now reports the version recorded by the running
  daemon separately from the installed CLI version. Daemons started before
  runtime version metadata was introduced are reported as unknown until restart.

---

## [0.8.5] - 2026-10-26

### Fixed

- Reuse one persistent background thread for periodic metrics exports instead
  of creating a new timer thread every interval. Export failures are isolated,
  later cycles continue, and orderly service shutdown stops the exporter after
  writing a final metrics snapshot.

---

## [0.8.3] - 2026-05-19

### Fixed

#### eBPF Capture - Self-Forwarded Trap Double-Counting
- **Fixed traps being counted twice per source IP in eBPF/raw socket mode**.
  The AF_PACKET raw socket sees outgoing traffic on the same interface, causing
  forwarded traps to be re-captured. Added `FORWARD_SOURCE_PORT` exclusion in
  `_raw_capture_loop()` to skip packets originating from our forwarding port,
  matching the BPF filter exclusion already present in sniff mode.

#### UDP Listener Cleanup - Reliable Shutdown
- **Fixed `cleanup_udp_sockets()` not stopping already-running receive loops**.
  `Future.cancel()` only works for tasks that haven't started yet. Replaced with
  per-port `threading.Event` stop flags that reliably signal running loops to
  exit, preventing dual-capture when switching capture modes.

#### eBPF Mode Flag - Dual-Capture Prevention
- **Fixed `ebpf_mode_active` flag not being set on successful eBPF start**.
  Added `set_ebpf_mode(True)` call in `try_ebpf_capture()` to guard against
  UDP socket listeners accidentally starting when eBPF capture is already active.

---

## [0.8.0] - 2025-02-11

### Added

#### New `config` Command Category
- **Added `trapninja config` top-level command category** for viewing all running
  configuration state including actual rule data, not just counts.
- Subcommands: `show`, `destinations`, `blocked-ips`, `blocked-oids`,
  `redirected-ips`, `redirected-oids`, `redirect-dests`, `listen-ports`, `validate`
- `trapninja config show` displays full configuration overview with all rules listed
- `trapninja config show --brief` shows counts only (compact summary)
- `trapninja config show --json` outputs full config as machine-readable JSON
- Individual subcommands (`blocked-ips`, `redirected-oids`, etc.) support `--json`
  for integration with automation scripts

#### Feature Flags
- Added `unified_v2c_pipeline`, `shadow_mode`, and `config_sync` feature flags
  in version metadata for 0.8.0

### Fixed

#### CLI Help Text - Updated to Subcommand Format
- **Fixed redirection help text** (`trapninja filter help`) which still showed
  old `--flag` style commands (e.g. `--redirect-ip`, `--list-blocked-ips`)
- All examples and command references now use the modern subcommand format
  (e.g. `trapninja filter redirect-ip`, `trapninja config show`)

#### SNMPv3 Decrypted Traps - Unified v2c Processing Pipeline
- **Fixed OID statistics not being recorded for SNMPv3 decrypted traps**. Previously,
  when SNMPv3 traps were successfully decrypted and converted to v2c, the trap OID
  was not extracted and the v3 handler had its own duplicated forwarding logic.
- **Decrypted SNMPv3 traps now route through the standard v2c processing pipeline**:
  - OID-based blocking rules are properly applied
  - OID-based redirection rules are properly applied  
  - IP-based redirection rules are properly applied
  - OID statistics are correctly recorded via `extract_trap_oid_fast()`
  - All filtering/forwarding behavior is consistent with native v2c traps
- Added `_process_v2c_payload()` unified method for processing v2c payloads from
  any source (native v2c or decrypted v3)
- Removed duplicated forwarding logic from `_process_snmpv3()` (~60 lines)

### Refactoring — All Phases Complete
- **R1.1: Optional Modules System** — Created `core/optional_modules.py` with lazy-loading
  registry replacing ~280 lines of scattered `try/except ImportError` boilerplate.
  Thread-safe typed wrappers for cache, stats, shadow, control, eBPF, fragmentation, and HA.
- **R1.2: Service Initializer** — Broke 850-line `run_service()` into 15 testable
  lifecycle phases in `core/service_init.py` (40+ tests)
- **R1.3: CLI Command Patterns** — Eliminated ~400 lines of duplicate block/unblock/redirect
  code via generic managers in `cli/command_base.py` (45+ tests)
- **R2.1: Command Registry** — Replaced ~700 lines of if/elif routing in `executor.py`
  with declarative registry in `cli/registry.py`. Executor reduced from ~950 to ~350 lines.
- **Phase 2: Legacy Removal** — Removed `cli/stats.py` (~430 lines), `metrics.py` (~80 lines),
  consolidated `redirection.py` (~280 → ~130 lines)
- See `docs/refactoring/REFACTORING-STATUS.md` for full details

### Documentation
- Updated GRANULAR_STATS.md with SNMPv3 OID tracking support
- Added troubleshooting section for SNMPv3 OIDs not appearing in stats
- Clarified that `--oid` query searches all tracked OIDs (not just top 100)
- Updated refactoring documentation to reflect all-phases-complete status

---

## [0.7.14] - 2026-01-07

### Fixed

#### Prometheus Metrics - Node Exporter Compatibility
- **Fixed missing trailing newline** in `.prom` file output that caused node_exporter's
  textfile collector to not read the metrics file. The Prometheus exposition format
  requires files to end with a newline character.

### Added

#### Metrics Configuration - JSON Output Control
- **Added `json_enabled` configuration option** to `metrics_config.json` allowing
  the JSON metrics file to be disabled while keeping Prometheus format output.
  Set `"json_enabled": false` to stop generating the `.json` metrics file.

### Documentation
- Added troubleshooting section for node_exporter integration issues
- Updated metrics configuration documentation with new `json_enabled` option

---

## [0.7.13] - 2025-12-31

### Changed

#### Code Cleanup: Removed Legacy Redundant Modules (~76KB Reduction)
- **Removed `ha.py` (36KB)** - Legacy monolithic HA implementation that was completely
  replaced by the modular `ha/` package. All imports resolve to `ha/__init__.py`.
  The package provides better organization:
  - `ha/state.py` - HA state machine
  - `ha/messages.py` - HA message types
  - `ha/config.py` - Configuration management
  - `ha/cluster.py` - Main HACluster implementation
  - `ha/api.py` - Public API functions
  - `ha/sync/` - Configuration synchronization
- **Removed `packet_processor.py` (40KB)** - Duplicated functionality from the
  `processing/` package. Updated `network.py` to use `processing.start_workers`
  and `processing.forward_packet` instead.
- **Updated `processing/__init__.py`** to export all necessary functions:
  `forward_packet`, `start_workers`, `shutdown_forwarder`, `SocketPool`

### Documentation
- Added `docs/refactoring/REFACTORING_PLAN.md` documenting the cleanup process
- Backups retained as `*.bak` files for safety during verification period

### Technical Notes
- All public APIs preserved through re-exports - no breaking changes
- Import statements simplified: `from .ha import ...` resolves to package
- Network module now uses processing package for all forwarding operations

---

## [0.7.12] - 2025-12-29

### Fixed

#### Critical: Daemon Restart Crash (Issue with --restart)
- **Fixed daemon crashing immediately after restart**. When using `--restart`, the
  daemon would start but crash within seconds, leaving a stale PID file.
- **Root cause #1**: The `start_daemon()` function in `daemon.py` was passing
  `--restart` to the subprocess along with `--foreground`. Since these are in a
  mutually exclusive argument group, the subprocess would crash on argument parsing.
- **Root cause #2**: The hidden `--foreground-daemon` argument was added to `parser`
  instead of `group`, so it didn't satisfy the `required=True` constraint on the
  mutually exclusive group - causing argparse to fail even after the first fix.
- **Solution**: 
  - Changed to use hidden `--foreground-daemon` argument instead of `--foreground`
  - Added `--foreground-daemon` to the mutually exclusive group (not just parser)
  - Added comprehensive filtering of ALL daemon control arguments:
    `--start`, `--stop`, `--restart`, `--status`, `--foreground`, `--foreground-daemon`
  - Only runtime configuration arguments are now passed to the subprocess

#### Daemon File Handle Leak
- Fixed file handle leak where `/dev/null` was opened but never closed when
  spawning the daemon subprocess.
- Now uses `subprocess.DEVNULL` which properly manages the file descriptor.

#### Missing Runtime Mode Support in Daemon Mode
- Fixed `--foreground-daemon` handler not passing shadow/mirror mode arguments
  to `run_service()`.
- Now properly passes: `--shadow-mode`, `--mirror-mode`, `--parallel`,
  `--capture-mode`, `--log-traps`, and `--debug`.

### Improved

#### Better Daemon Startup Verification
- Increased verification timeout from 10s to 15s for complex HA/cache setups
- Added progress feedback during control socket connection attempts
- When daemon crashes during startup, now shows last 10 lines from log file
- Better error messages with specific guidance for troubleshooting

#### Cleaner Subprocess Spawning
- Added `close_fds=True` to close inherited file descriptors in child process
- Logging console output disabled in daemon mode (stdout goes to /dev/null anyway)

---

## [0.7.11] - 2025-12-24

### Fixed

#### Config Sync Still Not Working After 0.7.10
- **Fixed `initialize_ha()` not passing `config_dir` to `HACluster`**. Even though
  the `ConfigSyncManager` was correctly rewritten in 0.7.10, the `initialize_ha()`
  function in `api.py` wasn't updated to accept and pass the `config_dir` parameter.
- **Solution**: Updated `initialize_ha()` signature to accept `config_dir` and
  `on_config_changed` parameters, and updated `service.py` to pass `CONFIG_DIR`.

### Changed
- Added diagnostic logging during config sync initialization to help debug issues
- Logger now created before config sync import to enable error logging
- HACluster now logs whether config sync is available, enabled, or why it's disabled

### Verification
After updating, check logs for:
```
Initializing config sync: config_dir=/etc/trapninja
Config sync peer: 192.168.x.x:8162
ConfigSyncManager created successfully
Config sync enabled
```

If you see "Config sync not available" or "module import failed", check for
Python import errors in the sync module.

---

## [0.7.10] - 2025-12-24

### Fixed

#### HA Config Sync Not Working
- **Fixed config sync between HA nodes not functioning**. The `ConfigSyncManager`
  constructor signature in `manager.py` didn't match how `cluster.py` was calling it,
  causing config sync to silently fail to initialize.
- **Root cause**: The sync manager expected `ConfigSyncConfig`, `get_ha_state()`, and
  `get_peer_info()` callbacks, but `cluster.py` was passing `peer_host`, `peer_port`
  directly. This caused a `TypeError` that was caught by the `try/except` import,
  setting `CONFIG_SYNC_AVAILABLE = False`.
- **Solution**: Rewrote `ConfigSyncManager` with simplified interface matching what
  `HACluster` provides. Now accepts `peer_host`, `peer_port` directly.

#### Secondary Doesn't Pull Configs on Startup
- **Fixed Secondary not receiving configs from Primary on startup**. When a node
  started as Secondary, it should pull shared configurations from Primary.
- **Solution**: `ConfigSyncManager.start(is_primary=False)` now automatically pulls
  all shared configs from Primary after a brief delay. Configs are written to the
  local config directory (`/etc/trapninja/` or configured path).

### Changed

#### Config Sync Message Handling
- Config sync now uses JSON messages over the HA TCP socket instead of HAMessage
  binary protocol. This simplifies handling and allows larger config payloads.
- Added `_handle_config_request_json()` and `_handle_config_push_json()` handlers
  in `cluster.py` to process config sync messages.
- Increased receive buffer to 65536 bytes to accommodate full config bundles.

#### Shared Config Files
The following files are synchronized between HA nodes:
- `destinations.json` - Trap forwarding destinations
- `blocked_ips.json` - Blocked source IP addresses  
- `blocked_traps.json` - Blocked trap OIDs
- `redirected_ips.json` - IP-based redirection rules
- `redirected_oids.json` - OID-based redirection rules
- `redirected_destinations.json` - Redirection target destinations

Local-only configs (never synced): `ha_config.json`, `cache_config.json`,
`listen_ports.json`, `capture_config.json`, `shadow_config.json`, `stats_config.json`,
`sync_config.json`

### Usage

Config sync is automatic when HA is enabled:
1. **Secondary startup**: Pulls all shared configs from Primary
2. **Primary file change**: Automatically pushes to Secondary (monitored every 10s)
3. **Checksum mismatch**: If heartbeat checksums differ 3+ times, Secondary pulls
4. **State change**: Becoming Secondary triggers a pull; becoming Primary enables push

Manual sync via CLI:
```bash
trapninja.py --ha-sync      # Sync configs based on current role
```

---

## [0.7.9] - 2025-12-24

### Fixed

#### HA Message Checksum Compatibility Between Versions
- **Fixed checksum validation failures during rolling upgrades**. When HA nodes ran
  different versions, the secondary would log "HA message checksum failed" because
  newer versions include `config_checksum` field in message serialization.
- **Root cause**: The `to_dict()` method always included `config_checksum: null` even
  when the field didn't exist in older versions. The MD5 checksum would differ because
  the original message's JSON didn't contain this field.
- **Solution**: Modified `to_dict(for_checksum=True)` to exclude newer optional fields
  when they are null, ensuring backward-compatible checksum calculation.
- **Impact**: HA clusters can now run mixed versions during upgrades without checksum
  failures. Nodes running 0.7.9+ will correctly validate messages from older versions.

#### Restart Command Leaves Daemon Stopped
- **Fixed `--restart` leaving TrapNinja stopped instead of restarting**. The
  `start_daemon()` function detected its own `--restart` process in the process list
  and incorrectly concluded TrapNinja was already running.
- **Root cause**: Process detection excluded `--stop` and `--status` but not `--restart`
  or `--start`, causing false "already running" detection during restart.
- **Solution**: Added `--restart` and `--start` to exclusion list in process detection.
  Refactored to use `_build_process_check_cmd()` helper to ensure consistent exclusions.

### Changed
- Improved HA checksum failure logging to indicate possible version mismatch
- Added debug logging with received vs calculated checksums for troubleshooting
- Refactored daemon process detection into `_build_process_check_cmd()` helper

---

## [0.7.8] - 2025-12-19

### Enhanced

#### Enhanced Prometheus/Observability Export
Reworked metrics export to focus on what observability platforms can't calculate natively:

**New Global Metrics:**
- `trapninja_traps_total` - Total traps received (counter)
- `trapninja_traps_forwarded_total` - Total forwarded (counter)
- `trapninja_traps_blocked_total` - Total blocked (counter)
- `trapninja_traps_redirected_total` - Total redirected (counter)
- `trapninja_unique_sources` - Unique source IPs (gauge)
- `trapninja_unique_oids` - Unique OIDs seen (gauge)
- `trapninja_uptime_seconds` - Stats collection uptime (gauge)

**New Per-IP Metrics:**
- `trapninja_ip_peak_rate_per_minute{ip="x"}` - Highest rate ever (persists after IP goes silent)
- `trapninja_ip_blocked_total{ip="x"}` - Blocked count per IP

**New Per-OID Metrics:**
- `trapninja_oid_peak_rate_per_minute{oid="x"}` - Highest rate ever observed
- `trapninja_oid_unique_sources{oid="x"}` - Unique IPs sending this OID (widespread vs localized)

**New Per-Destination Metrics:**
- `trapninja_dest_failures_total{destination="x"}` - Failed forwards

**Design Rationale:**
- Export peak rates because observability platforms can't calculate max for silent sources
- Export unique_sources because it shows if an issue is widespread or localized
- Don't export averages (Prometheus `rate()` calculates this natively)
- All metrics have proper `# HELP` and `# TYPE` annotations

---

## [0.7.7] - 2025-12-19

### Enhanced

#### Peak Rate Tracking for IPs and OIDs
- **Track highest rate ever observed** for each IP and OID
- Peak rate is checked every 5 seconds during trap processing
- New data exposed:
  - `peak_rate_per_minute`: Highest traps/minute ever seen
  - `peak_timestamp`: When the peak occurred
- **New sort option**: `--sort peak` for `--stats-top-ips` and `--stats-top-oids`
- **Updated table displays** now show:
  - `Rate/min`: Current rate (last 60 seconds)
  - `Peak/min`: Highest rate ever observed  
  - `Peak Time`: When the peak occurred
- **Detailed views** (`--stats-ip`, `--stats-oid`) show:
  - Current/Second, Current/Minute rates
  - Peak/Minute rate and when it occurred
- Use case: Identify IPs/OIDs that caused burst activity even if they're quiet now

Example:
```
# Find IPs that had the highest burst activity
trapninja --stats-top-ips --sort peak

# Find trap types that caused alarm floods  
trapninja --stats-top-oids --sort peak
```

---

## [0.7.6] - 2025-12-19

### Enhanced

#### Statistics Now Show Collection Period Across All Commands
- **All stats commands now display collection period context**:
  - `--stats-summary` - Full collection period section with start time, duration, and averages
  - `--stats-top-ips` - Header shows "(collected over 2d 14h 23m)"
  - `--stats-top-oids` - Header shows "(collected over 2d 14h 23m)"
  - `--stats-ip` - Header shows "(stats from last 2d 14h 23m)"
  - `--stats-oid` - Header shows "(stats from last 2d 14h 23m)"
  - `--stats-destinations` - Header shows "(collected over 2d 14h 23m)"
- **Summary now includes average rates over full collection period**:
  - "Current Rates (last minute)" - real-time throughput
  - "Average Rates (over Xd Xh Xm)" - historical average
- **Human-readable duration format** (e.g., "2d 14h 23m 15s")
- This provides context so "13,000,000 traps" shows scale
  (whether over 6 hours, 2 days, or a week)

---

## [0.7.5] - 2025-12-18

### Fixed

#### SNMPv3 Traps Now Respect Redirection Rules
- **Critical fix**: SNMPv3 traps were bypassing all redirection logic and always
  going to default destinations. After decryption and conversion to SNMPv2c,
  the code now properly checks:
  1. IP-based redirection rules (`redirected_ips.json`)
  2. OID-based redirection rules (`redirected_oids.json`)
- Also extracts and records trap OID from converted payload for granular statistics

---

## [0.7.4] - 2025-12-18

### Fixed

#### Metrics Files Not Available on Startup
- **Added initial export on collector start**. Previously, `trapninja_granular.prom`
  and `trapninja_granular.json` were not created until 60 seconds after service start.
  Now files are created immediately when the stats collector starts.

### Documentation

#### Added Trap Redirection Documentation
- **Added comprehensive Trap Redirection section to USER_GUIDE.md** covering:
  - How redirection works (IP rules checked before OID rules)
  - Step-by-step configuration for all three config files
  - Common OIDs to redirect with suggested tags
  - Complete example setup for SOC and change management routing
  - Verification and troubleshooting guidance
- **Updated Configuration Files table** to include redirection config files

---

## [0.7.3] - 2025-12-18

### Fixed

#### Rate Calculation: Remove 10,000/min Hard Cap
- **Replaced timestamp-based RateTracker with time-bucketed counting**. The previous
  implementation stored individual timestamps in a deque with `max_samples=10000`,
  causing rates to cap at 10,000/minute regardless of actual traffic.
- **New implementation uses 1-second buckets** with per-bucket counters, allowing
  accurate rate measurement for any traffic volume with fixed memory (~480 bytes
  per tracker for 60-second window vs unbounded growth previously).
- **Automatic bucket cleanup** removes buckets older than 2x window to prevent
  unbounded memory growth.

### Changed
- Removed unused `deque` import from `stats/models.py`

---

## [0.7.2] - 2025-12-18

### Fixed

#### Thread Safety: OrderedDict Mutation During Iteration
- **Fixed race condition in stats collector** causing `OrderedDict mutated during iteration`
  errors during high-traffic scenarios. The background export thread was iterating over
  the LRU dictionaries while the packet processing thread modified them.
- **All iteration operations now snapshot under lock**:
  - `export_prometheus()` - snapshots IP/OID/destination stats before iterating
  - `get_snapshot()` - snapshots for time range calculation
  - `get_top_ips()` / `get_top_oids()` - snapshots before sorting
  - `get_all_destinations()` - snapshots before iteration
  - `search_ips()` / `search_oids()` - snapshots before searching
  - `_cleanup_stale()` - identifies and deletes stale entries under single lock

---

## [0.7.1] - 2025-12-18

### Fixed

#### Statistics CLI TypeError
- **Fixed `_format_timestamp()` function** to handle both float (Unix timestamp) and
  string (ISO format) timestamps. The daemon returns Unix timestamps but the CLI
  function only handled ISO strings, causing `TypeError: argument of type 'float' is not iterable`
  when displaying statistics summary.

#### Rate Calculation Bug
- **Fixed incorrect rate projections** in statistics summary. Previously:
  - `per_minute` showed raw event count (not rate)
  - `per_hour` showed same value as per_minute due to limited sample window
- **Now correctly calculates projected rates**:
  - `per_second`: Actual events/second over last 60s
  - `per_minute`: per_second × 60 (projected rate)
  - `per_hour`: per_second × 3600 (projected rate)

### Documentation
- Updated `GRANULAR_STATS.md` with corrected example output and rate value explanations

---

## [0.7.0] - 2025-12-12

### Added

#### Granular Statistics System - Service Integration
- **Enabled granular statistics collection in service** - The stats module was fully
  implemented but never initialized. Now properly integrated into service startup.
- **Per-IP statistics**: Track trap volume, rates, and breakdowns per source IP
- **Per-OID statistics**: Track trap volume, rates, and source IP distribution per OID
- **Per-destination statistics**: Track forwards, success rates, and source breakdown
- **REST API server** for web frontend integration (optional, enable via env var)
  - `GET /api/stats/summary` - Overall statistics summary
  - `GET /api/stats/dashboard` - Full dashboard data for visualization
  - `GET /api/stats/ips/top` - Top source IPs by volume or rate
  - `GET /api/stats/oids/top` - Top OIDs by volume or rate
  - `GET /api/stats/ip/<ip>` - Detailed stats for specific IP
  - `GET /api/stats/oid/<oid>` - Detailed stats for specific OID
  - `GET /api/stats/matrix` - IP/OID matrix for heatmap visualization
  - `GET /api/health` - Health check endpoint
- **LRU-bounded storage** prevents unbounded memory growth
- **Automatic stale entry cleanup** removes idle entries
- **Prometheus export** with dimensional labels (per-IP, per-OID)
- **JSON export** for custom integrations

#### CLI Commands for Granular Statistics
- `stats summary` - Show statistics overview
- `stats top-ips [-n N] [-s sort]` - View top source IPs
- `stats top-oids [-n N] [-s sort]` - View top OIDs
- `stats ip <ip>` - Detailed stats for specific IP
- `stats oid <oid>` - Detailed stats for specific OID
- `stats destinations` - Destination statistics
- `stats dashboard` - Export full dashboard data
- `stats api [--host HOST] [--port PORT]` - Start standalone API server
- `stats export [-f format] [-o file]` - Export stats to file
- `stats reset` - Reset all statistics

#### Configuration
- New `config/stats_config.json` for granular statistics settings
- Environment variables for API server:
  - `TRAPNINJA_STATS_API_PORT` - Enable API server on specified port
  - `TRAPNINJA_STATS_API_HOST` - API server bind host (default: 0.0.0.0)

### Fixed

#### Critical: Granular Statistics Not Collecting
- **Root Cause**: The `trapninja/stats/` module was fully implemented with
  collector, models, API, and HTTP server, but `initialize_stats()` was never
  called in `service.py`. The packet processor imported `get_stats_collector()`
  but it always returned `None`.
- **Solution**: Added proper initialization of granular statistics system in
  service startup, with configuration from `CollectorConfig`.
- **Impact**: Per-IP/OID statistics now actually collect and can be queried
  via CLI commands or REST API.

### Documentation
- Added `documentation/GRANULAR_STATS.md` with comprehensive guide
- API endpoint reference with example responses
- Web frontend integration guide
- Prometheus/Grafana integration examples

---

## [0.6.0] - 2025-06-15

### Added

#### Redis-Based Trap Caching System
- **New cache module** (`trapninja/cache/`) for trap buffering and replay
  - `redis_backend.py`: Redis Streams-based cache with rolling retention
  - `replay.py`: Time-window based trap replay with rate limiting
  - Automatic retention trimming (configurable, default 2 hours)
  - Non-blocking cache operations - failures don't affect forwarding

#### Cache CLI Commands
- `--cache-status`: View cache statistics and per-destination info
- `--cache-query`: Preview cached traps for a time window
- `--cache-replay`: Replay cached traps with rate limiting
- `--cache-clear`: Clear cached entries (per-destination or all)
- `--cache-help`: Comprehensive cache system help

#### Cache Features
- Per-destination streams for isolated replay
- Flexible time formats: relative (`-2h`, `-30m`), time-only (`14:30`), full datetime
- OID and source IP filtering during replay
- Dry-run mode for replay preview
- Progress tracking during replay operations
- Automatic integration with existing forwarding pipeline

### Configuration
- New `cache_config.json` configuration file
- Configurable retention period, Redis connection, trim intervals
- Optional password authentication for Redis

### Documentation
- Added `documentation/CACHE.md` with comprehensive cache system guide
- Memory sizing guide for Redis capacity planning
- Integration guide for HA deployments

### Technical Details
- Cache writes are fire-and-forget (non-blocking)
- Traps cached after successful forwarding
- Background retention trimmer thread
- Statistics tracking: cached, cache_failures in processor stats

### Fixed

#### Critical: Metrics All Showing Zero Values
- **Root Cause**: The `metrics.py` module had its own counters that were never
  incremented by the packet processing code. The `packet_processor.py` used
  separate `AtomicStats` that weren't synced to the Prometheus exporter.
- **Solution**: Unified metrics system that collects from all sources:
  - `packet_processor.py` → AtomicStats (core processing metrics)
  - `network.py` → QueueStats (queue depth and utilization)
  - `ha.py` → HA cluster status (if enabled)
  - `cache.py` → Cache availability (if enabled)
- **New metrics added**:
  - `trapninja_fast_path_hits_total` - Packets using optimized path
  - `trapninja_slow_path_hits_total` - Packets requiring full parsing
  - `trapninja_fast_path_ratio` - Performance efficiency percentage
  - `trapninja_processing_rate` - Current packets/second
- **Documentation**: Added `documentation/METRICS.md` with full metrics reference
- **Testing**: Updated `tests/metrics-test.py` with integration tests

---

## [0.5.2] - 2025-01-09

### Fixed

#### Critical: Socket + Sniff Capture Duplication (2x Multiplication)
- **Disabled auto-start of UDP socket listeners** during config load
  - Old: `load_config(restart_udp_listeners)` started listeners before capture mode was determined
  - New: `load_config(None)` - listeners only start explicitly in socket mode
- **Added explicit socket cleanup** before sniff mode starts
- **Root cause**: UDP socket listeners were running simultaneously with Scapy sniff(),
  causing every packet to be captured twice (once by each method)
- Socket listeners now ONLY start in socket capture mode

#### Defense-in-Depth: Application-Level Duplicate Check
- Added safety check in `network.py`'s `forward_trap()` to reject packets with
  our source port (FORWARD_SOURCE_PORT) even if BPF filter fails

### Changed
- Capture mode selection now strictly enforces single capture method
- Improved logging for capture mode initialization

---

## [0.5.1] - 2025-01-09

### Fixed

#### Critical: Packet Re-Capture Loop (10x Multiplication)
- **Fixed BPF filter in sniff mode** - Changed to exclude our own forwarded packets:
  - Old: `udp port 162` (matched both incoming AND our outgoing)
  - New: `udp dst port 162 and not udp src port 10162`
- **Centralized FORWARD_SOURCE_PORT constant** (10162) in `core/constants.py`
- **Updated all forwarding modules** to use distinct source port:
  - `packet_processor.py` - Uses FORWARD_SOURCE_PORT for raw socket forwarding
  - `snmp.py` - Uses FORWARD_SOURCE_PORT for fallback forwarding
  - `network.py` - Uses FORWARD_SOURCE_PORT in Scapy fallback
  - `processing/forwarder.py` - Uses FORWARD_SOURCE_PORT for socket pool
- **Root cause**: Forwarded packets have dport=162 (standard trap port), so even
  changing source port alone wasn't enough - BPF filter must explicitly exclude
  packets from our forward source port
- **Documentation**: See `documentation/fixes/PACKET_RECAPTURE_LOOP_FIX.md`

### Changed
- BPF filter now explicitly excludes packets from FORWARD_SOURCE_PORT (10162)
- Forward source port changed from 162 to 10162 to enable packet identification

### Planned for Future Releases
- Additional EMS integrations
- Web UI for management and monitoring
- Advanced analytics and reporting
- Multi-tenant support
- Cloud deployment templates

---

## [0.5.0] - 2025-01-15

**Beta Release: High Availability, SNMPv3, and CLI Refactoring**

This is a major feature release combining HA capabilities, SNMPv3 decryption,
and a complete CLI architecture refactoring. Still in beta - API may change.

### Added

#### High Availability (HA)
- **Primary/Secondary coordination** with automatic role negotiation
- **Automatic failover** with configurable timeouts and delays
- **Heartbeat monitoring** with peer health detection
- **Split-brain detection** and resolution with priority-based election
- **Priority-based PRIMARY election** for controlled failover
- **Shared secret authentication** for HA communication (configurable)
- **Manual failover commands** for maintenance scenarios
- **Manual promotion/demotion** (`--promote`, `--demote`)
- **Persistent state tracking** across restarts
- **Prometheus metrics** for HA monitoring
- **HA help command** (`--ha-help`) with examples and scenarios

#### SNMPv3 Decryption
- **Transparent SNMPv3 to SNMPv2c conversion** for legacy system compatibility
- **Secure credential storage** using Fernet encryption
- **Support for all security levels**: authPriv, authNoPriv, noAuthNoPriv
- **Multiple authentication protocols**: MD5, SHA, SHA-224, SHA-256, SHA-384, SHA-512
- **Multiple privacy protocols**: DES, 3DES, AES-128, AES-192, AES-256
- **CLI commands** for credential management
- **Password-based credential protection** with Fernet key derivation
- **Automatic decryption** of incoming SNMPv3 traps
- **Transparent forwarding** as SNMPv2c to destinations

#### CLI Architecture
- **Modular CLI structure** with separated command modules:
  - `cli/parser.py` - Argument parsing configuration
  - `cli/validation.py` - Input validation and sanitization  
  - `cli/daemon_commands.py` - Service lifecycle commands
  - `cli/filtering_commands.py` - IP and OID filtering
  - `cli/ha_commands.py` - High Availability management
  - `cli/snmpv3_commands.py` - SNMPv3 credential management
  - `cli/executor.py` - Command orchestration
- **Thread-safe configuration management** with atomic file operations
- **Comprehensive input validation** with security-focused patterns
- **LRU caching** for validation functions
- **Interactive confirmation prompts** for destructive operations

#### Security
- **Command injection detection** in input validation
- **Path traversal prevention** 
- **XSS-pattern detection** in user inputs
- **Control character removal** from all user input
- **Input length limits** enforcement
- **Reserved name checking**

#### Configuration
- **HA configuration file** (`config/ha_config.json`)
- **SNMPv3 credential storage** (encrypted)
- **Per-file locking** prevents race conditions
- **Configuration caching** reduces file I/O

### Changed

#### Architecture
- **CLI module completely refactored** for separation of concerns
- **Command handling separated** into focused, testable modules
- **Configuration operations now atomic** with write-to-temp-then-rename
- **Enhanced error handling** throughout CLI layer
- **Improved daemon** for HA coordination
- **Better signal handling** for graceful restart

#### HA System
- **Improved peer discovery** with multi-attempt logic (3 attempts × 3s timeout)
- **Better state coordination** with manual override support
- **Enhanced split-brain handling** with configurable behavior
- **Graceful failback** mechanism with optional auto-failback
- **More informative status display** with actionable suggestions

#### Network Handling  
- **Multi-instance support** with proper port management
- **Enhanced listener** with HA state awareness
- **Forwarding control** based on HA state (PRIMARY forwards, SECONDARY doesn't)
- **Better error handling** in network operations

#### Metrics
- **Expanded Prometheus metrics** with HA-specific metrics
- **Per-destination metrics** for HA forwarding
- **State change tracking** for debugging

### Fixed
- **Race conditions** in configuration file access
- **Input validation edge cases** that could bypass security checks
- **Command argument parsing issues** in complex scenarios
- **Thread synchronization** in configuration reload
- **Split-brain scenarios** during startup
- **State persistence** across restarts
- **Network listener** port binding conflicts in multi-instance setup
- **Configuration reload** handling in HA scenarios
- **Memory leaks** in HA message handling

### Performance
- **Configuration caching** reduces file I/O by ~70%
- **LRU-cached validation** improves response time for repeated inputs
- **Precompiled regex patterns** eliminate runtime compilation overhead
- **Atomic operations** reduce lock contention
- **Minimal overhead** for HA heartbeats (~100 bytes/second)
- **Fast failover** (<5 seconds typical)

### Documentation
- **CLI module README** with comprehensive usage examples
- **HA deployment guide** with setup instructions
- **HA testing guide** with comprehensive test scenarios
- **SNMPv3 configuration guide** with examples
- **Extension guidelines** for adding new commands
- **Security best practices** documentation
- **Troubleshooting guides** for HA and SNMPv3 issues

### Notes
This release combines major features that would typically be spread across
multiple major versions. Since we're in beta (0.x.x), we're grouping related
functionality together. Breaking changes may occur in future 0.x.x releases.

---

## [0.4.0] - 2024-12-15

**Beta Release: eBPF Acceleration**

This release introduces optional eBPF (Extended Berkeley Packet Filter) acceleration
for significantly improved performance and reduced CPU usage.

### Added

#### eBPF Support
- **eBPF kernel-space packet filtering** for high performance
- **Reduced CPU usage** (up to 70% reduction in high-traffic scenarios)
- **Improved packet processing** throughput (2-3x improvement)
- **Graceful fallback** to raw socket capture when eBPF unavailable
- **eBPF support detection** at startup
- **Status reporting** for eBPF availability
- **Compatibility checking**:
  - Root privilege check
  - BCC library availability check
  - Kernel version check (4.4+ required)
- **Performance benchmarking** utilities

#### Startup Enhancements
- **Enhanced startup checks** with detailed status reporting
- **Feature detection** and reporting
- **Improved error messages** for missing dependencies
- **Installation guidance** for eBPF dependencies

### Changed

#### Packet Processing
- **Optimized packet processing pipeline** with eBPF path
- **Enhanced threading model** for better concurrency
- **Improved memory management** with packet buffer pooling
- **Better queue management** for packet handling

#### Performance
- **Reduced system call overhead** via eBPF
- **Lower context switching** with kernel-space filtering
- **Better cache utilization** with optimized data structures
- **Improved scalability** for high packet rates

### Fixed
- **Packet loss** during high traffic scenarios (100k+ traps/minute)
- **Memory leaks** in packet processing loop
- **Thread synchronization issues** in packet queuing
- **CPU spikes** during traffic bursts

### Performance Benchmarks
- **Without eBPF**: ~10k traps/sec, ~60% CPU
- **With eBPF**: ~30k traps/sec, ~20% CPU
- **Latency**: <1ms average with eBPF vs <5ms without

### Documentation
- **eBPF installation guide** (`install_ebpf_deps.sh`)
- **Performance tuning guide** with recommendations
- **Troubleshooting guide** for eBPF issues
- **Benchmark results** documentation

---

## [0.3.0] - 2024-11-01

**Beta Release: Enhanced Filtering and Metrics**

### Added

#### Filtering
- **OID-based filtering** with regex pattern support
- **IP-based filtering** with CIDR notation support
- **Trap blocking** by OID pattern
- **Redirection rules**:
  - By source IP
  - By OID pattern
  - By destination group
- **Dynamic configuration reload** without restart

#### Metrics
- **Prometheus metrics endpoint** (default: port 8080)
- **Key metrics**:
  - `trapninja_traps_received_total` - Total traps received
  - `trapninja_traps_forwarded_total` - Total traps forwarded
  - `trapninja_traps_dropped_total` - Total traps dropped
  - `trapninja_traps_processing_seconds` - Processing time histogram
  - `trapninja_active_connections` - Active network connections
- **Per-destination metrics** for detailed monitoring
- **Per-port metrics** for multi-listener scenarios

#### Configuration
- **Blocked IPs configuration** (`config/blocked_ips.json`)
- **Blocked OIDs configuration** (`config/blocked_traps.json`)
- **Redirection configurations**:
  - `config/redirected_ips.json` - IP-based redirection
  - `config/redirected_oids.json` - OID-based redirection
  - `config/redirected_destinations.json` - Destination redirection

### Changed

#### Filtering Engine
- **Enhanced filtering** with compiled regex for performance
- **Improved OID matching** with prefix matching support
- **Better CIDR handling** for IP filtering
- **Configuration caching** for faster lookups

#### Logging
- **Enhanced logging** with structured format
- **Per-filter logging** for debugging
- **Configurable log levels** per component
- **Log rotation** support

### Fixed
- **SNMP parsing** edge cases with malformed traps
- **Configuration validation** with better error messages
- **Memory usage** in long-running instances
- **Filter matching** corner cases

### Performance
- **Filter caching** reduces lookup time by 90%
- **Compiled regex** improves pattern matching
- **Reduced allocations** in hot paths

---

## [0.2.0] - 2024-09-15

**Beta Release: Multi-Port and Destinations**

### Added

#### Multi-Port Support
- **Multiple UDP ports** for trap reception
- **Port-specific configurations** via `config/listen_ports.json`
- **Independent listeners** per port
- **Port-based routing** to destinations

#### Destination Management
- **Destination groups** with tagging
- **Multiple destinations** per group
- **Load balancing** across group members (round-robin)
- **Destination health checking** (basic)
- **Configuration file** `config/destinations.json`

#### Redirection
- **Basic redirection rules** for trap routing
- **Tag-based routing** to destination groups
- **Conditional forwarding** based on source

#### Daemon Mode
- **Daemon mode** with proper daemonization
- **PID file** management
- **Signal handling** for graceful shutdown
- **Service management** compatibility

### Changed

#### SNMP Handling
- **Improved trap parsing** with better error handling
- **Enhanced network handling** with timeout management
- **Better socket management** for reliability
- **Improved exception handling** in packet processing

#### Configuration
- **Better configuration structure** with separate files
- **Configuration validation** on load
- **Default configurations** for common scenarios
- **Environment variable support** for overrides

### Fixed
- **UDP socket handling** issues with high load
- **Trap forwarding** reliability under packet loss
- **Memory leaks** in destination management
- **Signal handling** during shutdown

---

## [0.1.0] - 2024-08-01

**Initial Beta Release**

### Added

#### Core Functionality
- **SNMP trap reception** on single UDP port
- **Basic trap parsing** with SNMPv2c support
- **Simple trap forwarding** to single destination
- **Basic filtering** by source IP
- **Configuration file** support (JSON)

#### Features
- **Command-line interface** with basic options
- **Logging** to file and console
- **Configuration examples** included
- **Basic error handling** and recovery

#### Documentation
- **README** with installation instructions
- **Configuration examples** for common scenarios
- **Basic usage guide**

### Known Limitations
- Single listening port only
- No eBPF support
- No HA support
- No SNMPv3 support
- Basic filtering only
- No metrics/monitoring

---

## Road to 1.0.0

**Version 1.0.0 Requirements (Production-Ready)**

Before releasing 1.0.0, we need:

### Stability Goals
- [ ] API stability - no breaking changes for 6 months
- [ ] Extensive field testing in production-like environments
- [ ] Performance benchmarks under real NOC conditions
- [ ] Security audit completed
- [ ] Comprehensive test coverage (>80%)

### Feature Completeness
- [ ] Complete documentation suite
- [ ] Migration guides from 0.x to 1.0
- [ ] All critical bugs resolved
- [ ] Automated testing in CI/CD
- [ ] Production deployment guides

### Community Feedback
- [ ] Beta testing feedback incorporated
- [ ] At least 3 production deployments
- [ ] User feedback on API design
- [ ] Documentation validated by users

**Current Status: Beta (0.8.0)**
- ✅ Core features implemented
- ✅ HA and SNMPv3 working
- ✅ Performance optimized with eBPF
- ✅ Granular statistics system
- ✅ Redis caching with failover replay
- ✅ Comprehensive pytest test suite (~1,830 tests)
- ✅ Python packaging infrastructure (pip installable)
- ✅ Security hardening (CWE-284, HMAC-SHA256, input validation)
- ✅ Major refactoring complete (optional modules, service init, CLI registry)
- ⏳ Field testing in progress
- ⏳ Documentation being refined
- ⏳ Formal security audit planned

---

## Version History Summary

| Version | Date | Type | Key Features | Status |
|---------|------|------|--------------|--------|
| **0.8.0** | 2026-02-11 | Feature/Refactor | Config category, SNMPv3 pipeline fix, refactoring complete | **Current** |
| 0.7.14 | 2026-01-07 | Fix | Prometheus node_exporter compatibility | Beta |
| 0.7.13 | 2025-12-31 | Cleanup | Code cleanup, removed ~76KB redundant code | Beta |
| 0.7.12 | 2025-12-29 | Fix | Daemon restart crash fix, startup verification improvements | Beta |
| 0.7.11 | 2025-12-24 | Fix | Config sync init fix, pass config_dir to HACluster | Beta |
| 0.7.10 | 2025-12-24 | Fix | HA config sync working, Secondary pulls on startup | Beta |
| 0.7.8 | 2025-12-19 | Enhancement | Enhanced Prometheus export with peak rates | Beta |
| 0.7.7 | 2025-12-19 | Enhancement | Peak rate tracking & --sort peak | Beta |
| 0.7.6 | 2025-12-19 | Enhancement | Stats collection period & averages | Beta |
| 0.7.5 | 2025-12-18 | Patch | SNMPv3 redirection fix | Beta |
| 0.7.4 | 2025-12-18 | Patch | Export metrics on startup, Redirection docs | Beta |
| 0.7.3 | 2025-12-18 | Patch | Remove rate calculation 10k/min cap | Beta |
| 0.7.2 | 2025-12-18 | Patch | Thread-safety fix for stats export | Beta |
| 0.7.1 | 2025-12-18 | Patch | Stats CLI fix, Rate calculation fix | Beta |
| 0.7.0 | 2025-12-12 | Minor | Granular statistics, Stats API | Beta |
| 0.6.0 | 2025-06-15 | Minor | Redis caching, Unified metrics | Beta |
| 0.5.x | 2025-01-15 | Minor | HA, SNMPv3, CLI refactoring | Beta |
| 0.4.0 | 2024-12-15 | Minor | eBPF acceleration | Beta |
| 0.3.0 | 2024-11-01 | Minor | Enhanced filtering, Metrics | Beta |
| 0.2.0 | 2024-09-15 | Minor | Multi-port, Destinations | Beta |
| 0.1.0 | 2024-08-01 | Initial | Basic forwarding | Beta |

---

## Semantic Versioning During Beta (0.x.x)

While in beta, we follow these guidelines:

- **0.MINOR.PATCH** format indicates pre-release software
- **MINOR** version bumps may include breaking changes
- **PATCH** version bumps for bug fixes only
- **Major features** increment MINOR version
- **Breaking changes** are documented clearly in release notes
- **Migration guides** provided for breaking changes

Once we reach **1.0.0**:
- **MAJOR** version for breaking changes
- **MINOR** version for new features (backward compatible)
- **PATCH** version for bug fixes only

---

## Upgrade Notes

### Upgrading to 0.5.0 from 0.4.x
- **Add HA configuration** if using HA features (optional)
- **SNMPv3 credentials** need to be added via CLI (optional)
- **New configuration files** - examples provided
- **CLI structure changed** - imports may need updates if using programmatically
- **Test failover** before production deployment (if using HA)
- **Review security settings** - new input validation may affect custom scripts

### Upgrading to 0.4.0 from 0.3.x
- **Install eBPF** dependencies for best performance (optional)
- **Run as root** if using eBPF
- **Works without eBPF** - graceful fallback

### Upgrading to 0.3.0 from 0.2.x
- **New configuration files** for filtering and metrics
- **Metrics endpoint** enabled by default on port 8080
- **OID filtering** may affect existing trap flows - test thoroughly

### Upgrading to 0.2.0 from 0.1.x
- **Configuration format changed** - use separate JSON files
- **Port configuration** moved to `listen_ports.json`
- **Destinations** now in `destinations.json`

---

## Development Process

### Versioning Policy (Beta)
We follow [Semantic Versioning](https://semver.org/) with beta adaptations:
- **0.MINOR.x**: New features, may include breaking changes
- **0.x.PATCH**: Bug fixes, backward compatible
- **1.0.0**: Stable release when production-ready

### Release Process
1. Update `VERSION` file
2. Update this `CHANGELOG.md`
3. Run verification tests: `python tests/test_versioning.py`
4. Commit: `git commit -m "Release v0.x.0"`
5. Tag: `git tag -a v0.x.0 -m "Release 0.x.0: Description"`
6. Push: `git push origin main && git push origin v0.x.0`

### Contributing
When contributing, please:
- Add changes to `[Unreleased]` section
- Follow the existing format
- Group changes by type (Added, Changed, Fixed, etc.)
- Reference issue numbers where applicable
- Note if changes are breaking

---

[Unreleased]: https://github.com/yourusername/trapninja/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/yourusername/trapninja/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/yourusername/trapninja/compare/v0.8.8...v0.9.0
[0.8.8]: https://github.com/yourusername/trapninja/compare/v0.8.7...v0.8.8
[0.8.7]: https://github.com/yourusername/trapninja/compare/v0.8.6...v0.8.7
[0.8.6]: https://github.com/yourusername/trapninja/compare/v0.8.5...v0.8.6
[0.8.5]: https://github.com/yourusername/trapninja/compare/v0.8.4...v0.8.5
[0.8.0]: https://github.com/yourusername/trapninja/compare/v0.7.14...v0.8.0
[0.7.14]: https://github.com/yourusername/trapninja/compare/v0.7.13...v0.7.14
[0.7.13]: https://github.com/yourusername/trapninja/compare/v0.7.12...v0.7.13
[0.5.0]: https://github.com/yourusername/trapninja/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/yourusername/trapninja/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/yourusername/trapninja/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/yourusername/trapninja/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/yourusername/trapninja/releases/tag/v0.1.0
