# Named Trap Capture Sessions

**Status:** Phases 1/2 and managed Phase 3 replay implemented; v3 output regeneration deferred

**Date:** 2026-12-08

**Baseline:** TrapNinja 0.10.0

**Branch:** `feature/trap-capture-sessions`

The architecture below describes the complete target. Implemented behavior is
described in [Phase 1](#phase-1-implementation-0110) and
[Phase 2](#phase-2-implementation-0120) and
[Phase 3](#phase-3-implementation-0130). The target v3 test-identity output mode
remains deferred by operator agreement; current managed replay converts v3 to v2c.

## Container Operations

The host wrapper runs capture commands inside the running TrapNinja container.
The deployed template mounts host tcpdump read-only and the image wrapper
supplies host libraries plus the tcpdump account needed for privilege dropping.
Qualify that host/image integration; image imports alone do not test it.

Capture storage is mounted read-write at `/var/lib/trapninja/captures` with
private ownership/modes. The controller remains foreground in its `podman exec`
session; issue stop/status from another wrapper invocation. Active controllers
and tcpdump cannot survive container recreation: stop and finalize recordings
before upgrade/restart. Failed/interrupted persistent files are not completed
recordings.

Archive import/export paths are container paths. Use approved private mounted
storage, for example:

```bash
trapninja capture export <session-id> \
  --output /var/lib/trapninja/captures/scenario.tar
```

With the standard mount the archive is visible at that host path. A path in host
`/tmp` or an arbitrary host home directory is not automatically available.
Set capture `metrics_directory` to a mounted directory readable by the host
collector, normally `/opt/metrics`; the application default differs.

Unattended recording needs separately reviewed supervision of the foreground
exec/controller and its child. The daemon Quadlet is not a detached recording
service. Managed replay remains lab-only with separate profiles/credentials
and egress restrictions, not a task to inject into the live container.
See [CONTAINER.md](CONTAINER.md#capture-sessions) and [REPLAY.md](REPLAY.md).

## Phase 1 Implementation (0.11.0)

Available commands are `capture start`, `capture stop`, `capture status` and
`capture list`. Start runs a foreground controller with its own passive tcpdump
child; the live forwarding daemon and HA state machine are unchanged. Capture
needs no credentials or BCC; v1/v2c/v3 packet bytes are retained unchanged.

```bash
trapninja capture start --name router-link-test --source 192.0.2.10 \
  --source 198.51.100.0/28 --interface eth0 --ports 162,1162 --duration 4h
trapninja capture list
```

Use repeatable `--source` and plural `--ports` exactly as shown. Releases before
0.12.1 can reject `--source` as ambiguous with hidden legacy `--source-filter`
and `--sources` flags on older Python 3.12 argparse versions. This is a root
parser bug, not an instruction to replace `--source` with either legacy flag.
Upgrade to 0.12.1 or later; root options then require their full names.

The controller prints its generated session ID. From another terminal under
the same OS identity, use `capture stop <session-id>`, then `capture status
<session-id>` until finalization completes. Ctrl-C/SIGTERM also stop gracefully.
All commands support root-level `--json`; start emits the ID to stderr and its
final result to stdout. Nonzero exit means failure; capture quality must also
be inspected even when finalization succeeds.

Configuration is loaded from `capture_sessions.json` in the selected config
directory, not the legacy capture template. No daemon startup integration
enables recording. Defaults:

| Setting | Default |
|---|---|
| `storage_root` | `/var/lib/trapninja/captures` |
| `metrics_directory` | `/var/log/trapninja/metrics` |
| `max_duration_seconds` | 14,400 (four hours) |
| `max_session_bytes` | 1,073,741,824 (1 GiB of pcap data; metadata is additional) |
| `min_free_bytes` | 2,147,483,648 (2 GiB) |
| `permitted_interfaces` | `[]`; any concrete local interface, not `any` |

Restrict interfaces for production. Existing storage must be owned by the
controller identity with mode 0700; files are 0600. The metrics directory must
be owned by that identity and not group/world writable. Metadata and metrics
are atomically replaced. One session runs per storage root; do not configure
multiple roots to circumvent recorder serialization on one host.

The native backend uses ingress-only capture, no name resolution or promiscuous
mode, a full snap length and validated IP/CIDR/port filters including VLAN and
UDP-fragment candidates. Broad fragment records are retained, not reassembled
or classified as SNMP by Phase 1. Packet counts mean captured frames, not
validated alarms. Whole records are written incrementally under an exact byte
ceiling; limits never silently overwrite earlier data. Duration/stop requests
allow a bounded flush period, so final stop time can exceed the requested end.
Quiet sessions finalize as valid header-only pcaps.

Each recorded session contains one pcap segment and `manifest.json`. Phase 2
adds an offline summary index and archive/retention operations; there is still
no per-trap index, capture rollover or managed `replay session`. Failed/interrupted
files may retain `.partial`; do not treat them as complete scenarios.
Host-local checksums identify finalized
pcap contents; plain capture files expose communities/alarm data to readers.

For unattended use, the separate deployment repository must provision tcpdump
(including `-Q in` support), least privileges, storage and a foreground systemd
unit with `KillMode=control-group` and a sufficient stop timeout (at least 15
seconds plus finalization time). Do not rely on a terminal background job.
SIGKILL/power loss cannot finalize a recording; missing controller locks are
reported as interrupted. Supervision is required to clean up the child after
an uncatchable controller failure; do not start a replacement until the old
unit/capture process has been stopped.

Independent `trapninja_capture.prom` gauges describe the latest session:
active state, packet/byte counts, failures, backend drops when known, loss
detected/unknown and controller last-update Unix time. They reset per session,
not cumulative application totals. Alert on stale last-update while active;
a killed controller cannot publish a final zero. Stop reason remains available
in the manifest/status. Unknown backend statistics never imply losslessness.

Unit tests mock native capture; offline synthetic captures can verify filter
behavior without opening an interface. RHEL ingress/VLAN/fragment coverage,
privilege setup and forwarding-load regression still require lab qualification
before production rollout. Existing file replay remains unchanged and is not
the complete safe lab-session workflow described below.

## Phase 2 Implementation (0.12.0)

Phase 2 adds inspection, portable archives and explicit retention management.
These operations are independent CLI processes; they never import the live
forwarding pipeline, access credentials, resolve DNS or change HA.

```text
trapninja capture show <session-id>
trapninja --json capture show <session-id>
trapninja capture export <session-id> --output /approved/private/scenario.tar
trapninja capture import /approved/private/scenario.tar
trapninja capture pin <session-id>
trapninja capture unpin <session-id>
trapninja capture delete <session-id> --yes
trapninja capture prune
trapninja capture prune --apply --yes
```

**Inspection:** `show` verifies segment sizes/SHA-256 and frame counts, streams
the completed pcap and atomically writes `index.json`. Export and import also
derive a fresh index rather than trusting cached summaries. The index includes
source IP frame counts/time ranges, overall microsecond timestamps, decoded
notification versions and observable numeric trap OIDs. It does not resolve
MIB alarm names. SNMPv1 generic traps map to standard `snmpTraps` OIDs;
enterprise-specific traps map to `enterprise.0.specific` (RFC 3584).
Plaintext v3 scoped notifications can expose OIDs; encrypted v3 remains opaque.
Communities, USM fields, arbitrary varbind values and decrypted data are never
included in summaries.

Inspection supports classic microsecond pcap with Ethernet (up to two VLAN
tags), raw IPv4, loopback and Linux cooked v1/v2 link types. Unsupported formats
fail explicitly. Fragmented UDP frames are counted, not reassembled or assigned
trap OIDs. Malformed/truncated/unclassified data has explicit counters, not a
claim of full SNMP coverage. Device and OID summaries each retain at most 1,024
distinct keys; overflow counts and `summary_limited` expose omitted detail.
All frames still contribute to the total. These are aggregate summaries, not
a per-packet searchable index.

**Archives:** export writes a private, uncompressed USTAR `.tar` containing only
the manifest, index and declared pcap segments. Choose an absolute output path
outside capture storage in an approved 0700 directory owned by the operator
(created privately if missing). Existing output files are never overwritten.
Archives must be owned by the importing identity, mode 0600, regular and not
linked. Transfer through approved SFTP/SCP, then apply destination ownership
and permissions before importing.

Import accepts this format only, not arbitrary tar/pcap, compressed files or
PAX/GNU extensions. It rejects links, directories, traversal/nested paths,
duplicate/extra members, invalid metadata, checksum/index mismatches and
truncation/trailing data. Limits: 64 pcap segments, 66 total members, 64 KiB
manifest, 4 MiB index and aggregate pcap bytes no greater than the destination's
`max_session_bytes`; archive overhead is also bounded. Disk reserve is checked
before import and as data is staged. Files are staged privately and registered
only after full validation. Normal failures remove staging; an uncatchable
process/host failure can leave a hidden `.import-*` directory requiring
administrator inspection and approved cleanup.

Each import receives a **new local UUID**, preserving `origin_id` and recording
`imported_at`; existing sessions are never replaced. Pinning is local and is
reset on import. Pcap bytes/checksums are unchanged. Manifest/index contain the
new local ID. Checksums prove consistency, not authenticity or confidentiality;
only import recordings from approved trusted sources.

**Retention:** `retention_days` defaults to **0** (keep indefinitely). Setting
an integer from 1 to 36,500 enables age-based *selection*, not background
deletion. `capture prune` previews expired completed sessions;
`capture prune --apply --yes` explicitly deletes them. Age starts at local
import time for imported recordings, otherwise recording stop time.
Pinned recordings, active sessions and failed/interrupted evidence are excluded
from pruning. Explicit deletion requires `--yes`; pinned sessions must first be
unpinned. Failed/interrupted recordings require explicit per-session deletion.
Deletion refuses unexpected directory contents rather than recursively removing
arbitrary files.

Management operations are serialized per storage root and refuse a session
whose controller lock is held. Inspection/export require completed recordings.
Capture status/list remain available separately. Management errors are logged
and return nonzero; the Phase 1 capture-controller gauges are not management
operation counters. Budget shared CPU/disk for inspection and transfer as well
as recording. No new Python dependencies, automatic expiry worker, encryption
scheme or replay command is introduced.

## Phase 3 Implementation (0.13.0)

Named sessions now feed directly into managed lab replay. Export/import is
unchanged: after transfer, use the **new local imported UUID**.

1. On a **separate lab host**, provision a private mode-0600 routing profile
   based on [replay-lab.json](../config.example/replay-lab.json).
   Replace the documentation-only destination with your approved lab receiver
   in **both** `destinations` and `allowlist`.
2. Verify and preview without sends or timing waits:

   ```bash
   trapninja replay session <session-id> --test-profile /etc/trapninja/replay-lab.json --dry-run
   ```

3. Run, optionally repeating the scenario:

   ```bash
   trapninja replay session <session-id> --test-profile /etc/trapninja/replay-lab.json --repeat 3
   ```

The profile is the entire effective lab routing configuration; nothing is
inherited from production destinations, filters or credential stores.
Default playback caps the **input trap rate at 50/second**, compresses idle
gaps to **at most one second**, and runs once. Profiles can set `rate`
(positive, at most 10,000), `timing` (`compressed` or `original`) and
`max_gap_seconds` (0-3,600). Original timing still respects the rate cap.
`--repeat` accepts 1-1,000; Ctrl-C cooperatively cancels. No unbounded-repeat or
managed safety-bypass flag exists; unset `TRAPNINJA_REPLAY_ALLOW`.

The profile supports numeric IPv4/port `allowlist`, `destinations`, `blocked_dest`,
`redirected_destinations` (tag-to-endpoint lists), `redirected_ips` (IP/CIDR-to-tag),
`redirected_oids` (numeric OID-to-tag), `blocked_ips` (IPs/CIDRs), `blocked_traps`
(numeric OIDs), and optional replay-selection `sources` (IPs/CIDRs) and `ports`.
Empty sources select all; empty ports use the recording's configured ports.
Every endpoint, including unused redirections, must be allowlisted. A second
allowlist check runs at each send boundary. No DNS resolution is used.

Replay locks the session against deletion/pruning, verifies its checksums and
frames, and starts an independent interpreter with a fixed lab snapshot.
It reuses the existing parser, OID/range filtering, routing and forwarding
methods synchronously, without starting live listeners, HA, Redis, worker
queues or production statistics/metrics. It does **not** exercise capture
drivers, queue/burst behavior or HA arbitration. Standard forwarding preserves
the recorded IPv4 source using the existing raw/Scapy sender, so lab socket
privileges and source-spoofing/egress policy still apply. A live daemon PID
or uncertain PID state blocks managed replay; the gate alone cannot identify
a production host. Enforce separate hosts and network egress controls.

Complete nonoverlapping IPv4/UDP fragments are reassembled offline across
segments. Limits: 64 pending datagrams, 128 fragments/datagram, 4 MiB pending
payload and 30 seconds of capture time. Overlaps/duplicates, truncation,
invalid lengths, exceeded bounds and incomplete EOF evidence stop the run
explicitly. Earlier complete traps may already have been sent: failed runs are
not transactional. Original capture bytes and timestamps are never rewritten.

**SNMPv3:** provision the authorized source users separately through the
existing encrypted credential-store interface, then set the profile's absolute
`credentials_file`. Keys are not included in capture archives or profiles.
Matching source identity and USM authentication are checked (including SHA-2
digest lengths); historic engine time is intentionally not a live freshness
gate. The existing decoder converts to v2c and applies normal lab OID routing.
Missing/wrong credentials or failed/lossy conversion fail the run without
encrypted original-byte fallback. A strict varbind-encoding comparison rejects
conversions that would change the recorded event. Underlying payload-bearing
decoder diagnostics are not emitted by the isolated worker; failures have
sanitized warnings, counters and reports. Fresh v3 **output** identities,
persistent engine state and v3 receiver interoperability remain deferred.

Each invocation prints a new run UUID and private report directory at
`<storage_root>/.replay-runs/<run-id>/`. `report.json` and `replay.prom`
persist separately from production metrics, alongside the private request/lab
snapshot. Root-level `--json` emits one report object, including the effective
credential-free profile, without the interactive preview. Reports reference
source/profile digests and distinguish frames,
datagrams/reassembly, selection, dry-run would-send counts, processing,
per-destination UDP send outcomes, unread input, pending work and cancellation.
Processing/send failures return nonzero. `injected` means a synchronous pipeline
call, not queue acceptance; UDP success does not prove NMS receipt/acceptance.
No automatic run-report pruning or archive export is implemented.

See [REPLAY.md](REPLAY.md) for the distinction from existing `replay run`.
Before operational release, qualify actual RHEL privileges, source addressing,
representative source v3 protocols and lab NMS v2c reception. The separate
deployment repository must provision the profile/credential permissions and
lab egress controls; no new dependencies or runtime installation are needed.

## 1. Purpose and Confirmed Requirements

Capture alarms from otherwise quiet devices during controlled fault testing,
then retain the resulting scenario for repeatable fault-management regression
tests without needing to reproduce the device fault.

- Capture on either a production or a lab server alongside normal operation.
- Select multiple source device IP addresses/CIDRs and ingress trap ports.
- Name the session and record its test purpose.
- Capture for a few hours with a required maximum duration.
- Allow an operator to stop capture as soon as testing ends.
- Replay only on a separate lab/test instance, never on the capture server
  merely because it holds the recording.
- Support SNMPv1, SNMPv2c and SNMPv3 in the first release.
- Retain selected recordings for future regression testing.
- Capture-file and archive encryption is optional, subject to site policy;
  restricted file access and approved secure transfer remain required.
- Do not alter live filtering, routing, forwarding, statistics or HA behavior.

## 2. Existing Capabilities and Gaps

[REPLAY.md](REPLAY.md) describes the existing file replay workflow.
[ReplayEngine](../src/trapninja/replay_engine.py) streams capture files and
injects source IP, destination port and UDP payload into processing workers.
It is not a network packet re-emitter and does not recreate the original
device connection or test the lab receive/capture path.

The current implementation has important limitations:

- Phases 1 and 2 provide recording, aggregate inspection, archive transfer and
  explicit retention controls. Per-packet indexing and managed session replay
  remain absent.
- Replay uses configured forwarding destinations. A PID-file check alone is
  not proof that destinations or the host are safe.
- Timing currently waits only for positive gaps below five seconds; gaps of
  five seconds or more are skipped rather than faithfully reproduced.
- SNMPv3 regeneration can fall back to the original payload after failure.
  That is not suitable for a scenario promising regenerated test security state.
- The reader explicitly handles IPv4/UDP packets; IP fragment reconstruction
  is not provided by its replay loop.
- Separate replay progress metrics do not establish full isolation of every
  downstream statistic/export or prove NMS receipt.

Reuse streaming, packet parsing, processing-worker orchestration and existing
SNMP helpers where appropriate, but validate their contracts before claiming
support for managed scenarios.

## 3. Architecture Decision: Independent Passive Recorder

```text
Device traps on selected interface
    |
    +--> Existing TrapNinja receiver --> existing forwarding (UNCHANGED)
    |
    +--> Independent passive recording process
              |
              +--> bounded capture files + session manifest
                            |
                       explicit finalize
                            |
                     approved archive transfer
                            |
                   separate lab/test instance
                            |
                   inspect + verify + dry run
                            |
                   existing replay workers
                            |
                   explicit test destinations
```

Use a separate recording process, not a tee in `packet_queue` or a callback in
the forwarding thread. Capture therefore adds no per-trap application work to
the existing forwarding pipeline. It still consumes shared CPU, memory, disk
and NIC capture resources; production deployment requires resource controls
and representative load testing.

The proposed first backend is a managed native `tcpdump` child process writing
standard pcap. Python validates and stores complete records in the independent
controller, never on the forwarding path; no new BCC dependency is needed.
Treat `tcpdump` as an explicit optional feature prerequisite, installed through
the air-gapped platform workflow. Verify the supported RHEL versions, capture
drop reporting and privileges before implementation. Missing prerequisites
must reject capture start with actionable errors, not affect the live daemon.

The session controller owns the recorder process, storage limits and stop
requests. It is independent of the forwarding daemon and can operate on a
test host without that daemon. Use managed lifecycle/supervision, not an
untracked shell background process.

## 4. Capture Selection and Fidelity

- Require an explicit interface, source IP/CIDR allowlist and destination ports.
- Compile validated structured values into a packet filter; never accept an
  arbitrary shell command or interpolate user input through a shell.
- Capture receive direction where supported. Exclude TrapNinja forwarding
  source traffic and constrain destination addresses where required to prevent
  recording forwarded copies, particularly on same-interface forwarding.
- Do not bind the live UDP ports or change the existing capture mode.
- Preserve timestamps, original addresses/ports and full SNMP payload bytes.
- Record before application filtering/decryption so blocked alarms and original
  encrypted v3 messages remain available as test evidence.
- Retain duplicate arrivals and repeated alarms; do not deduplicate evidence.
- Limit the first release to IPv4 to match the existing replay path. Report
  this explicitly; IPv6 requires a separately approved replay extension.

Non-initial IP fragments do not contain UDP ports. A simple UDP-only capture
filter can silently miss them. The filter must include relevant fragments from
selected sources. Lab replay must reconstruct complete IPv4 datagrams, then
select configured UDP ports and reject incomplete/overlapping assemblies with
explicit counters. Do not feed fragment payloads to the replay engine as traps.
VLAN link types, timestamp precision and maximum datagram size need coverage.

IP/CIDR filtering is the initial scope. OID filtering is not required and is
not generally possible on encrypted SNMPv3 without credentials.

## 5. Session Lifecycle and Stop Behavior

```text
STARTING --> RECORDING --> STOPPING --> FINALIZING --> COMPLETE
    |            |             |             |
    +------------+-------------+-------------+--> FAILED / INTERRUPTED
```

Capture health is separate from lifecycle: a session may finalize successfully
but have `loss_detected` or `loss_unknown` quality. Do not label it lossless.

Each session has a generated immutable ID and a human-readable name. One
controller permits one active capture initially; reject overlapping starts
rather than accidentally running duplicate recorders.

Start validates everything before launching capture: selectors, duration, byte
budget, disk reserve, restricted storage permissions, capture backend and any
additional storage protections required by site policy.

Stop must:

1. Stop accepting new packets at the recorder and record the actual stop time.
2. Request graceful recorder termination using its owned process identity.
3. Flush/close files and collect available capture/drop statistics.
4. Finalize checksums and manifest; generate the summary index during offline inspection.
5. Return the final session state or report that finalization is still running.

Repeated stop requests are idempotent. Verify process ownership and avoid PID
reuse hazards; never kill processes by name. Apply a bounded shutdown deadline.
Forced termination preserves recoverable data but marks the recording interrupted.

Auto-stop on duration, byte budget, low disk space or fatal recording error.
Do not silently overwrite earlier segments or delete recordings to make room.
Controller/host failure must leave identifiable partial files; recovery can
salvage valid records into a separately marked incomplete session.

Quiet sessions with zero traps are valid and must be clearly distinguishable
from recorder startup failure.

## 6. Recording Format and Storage

Proposed node-local layout:

```text
/var/lib/trapninja/captures/<session-id>/
    manifest.json
    packets-000001.pcap
    packets-000002.pcap
    index.json
```

The manifest records:

- Schema version, ID/name, purpose, application version and capture host.
- Requested and actual start/stop times in UTC, interface and selectors.
- Duration/byte limits, stop reason and lifecycle/quality status.
- Segment order, format, byte lengths and SHA-256 digests.
- Packet records and capture/drop counters with their backend-defined meanings.
- Whether data was truncated, lost, interrupted or cannot be assessed.

The index is generated off the capture path and summarizes devices, timestamps,
SNMP versions and observable trap types. Encrypted v3 OIDs remain unknown
unless inspected later with authorized credentials on the test host. Do not
export decrypted payloads or credentials into the index or manifest.

Write metadata atomically. Use partial filenames until segment close; an
active session must not be offered as a verified finalized export. Finalize
segments without rereading large captures on the forwarding process.

Retain completed recordings until explicit operator deletion or an approved
retention policy. Selected scenarios may be pinned against automated expiry.
Storage limits still prevent new recordings when pinned content fills capacity.
Archive transfer is explicit and outside HA configuration synchronization.

### Moving Recordings Between Environments

The initial export is a portable, unencrypted archive containing the finalized
pcap segments, manifest and index. No custom encryption format or capture-key
distribution system is required. Compression, if used, is not encryption.

1. Export a completed session into an approved restricted directory, preserving
   the original recording and including the manifest's segment checksums.
2. Transfer through approved SFTP/SCP or the site's managed secure file-transfer
   process. Do not copy production routing or credential-store files.
3. Import into restricted storage on the lab/test server. Validate archive
   paths, sizes, schema and checksums before registering the session; apply
   local ownership and permissions rather than trusting archive permissions.
4. Inspect and dry-run, then replay using an explicitly selected lab profile.

Export/import staging files and transfer copies have the same access and
retention requirements as the original capture. Clean up temporary files after
success or failure; do not leave unrestricted archives in shared directories.
Backups and long-term scenario storage must follow the same site policy.

Approved filesystem or archive encryption may be applied by deployment tooling
when required. Filesystem encryption does not travel with a copied file, and
SFTP/SCP protects transport, not storage at either end. Encryption-specific
packaging/key management is outside the initial application feature.

## 7. Data Protection

Capture files are sensitive: v1/v2c communities and alarm contents can be
plaintext, while v3 headers can reveal usernames and engine identifiers.
SNMPv3 does not necessarily encrypt alarm contents: this depends on the
message's security level. Anyone with file access can inspect unencrypted
capture contents. The baseline accepts that exposure within the approved
environment; deployments must confirm it meets their data-handling policy.

- Capture files and exported archives are unencrypted by default. Encryption
  at rest is optional unless required by site policy; do not require encrypted
  volumes or portable encryption keys for the baseline workflow.
- Require approved secure transfer between environments, such as SFTP/SCP.
- Directory permissions 0700, files 0600, restricted ownership.
- No community strings, payload bytes, auth/privacy keys or passwords in logs,
  manifests, CLI output or Prometheus labels.
- Keep original/test SNMPv3 credentials in the secure credential interface,
  separately provisioned; never bundle the credential store with a scenario.
- Validate canonical paths, reject traversal/symlink escapes and use generated
  identifiers for storage paths.
- Privilege-separate capture from management; do not grant capabilities to the
  shared system Python binary.
- Authenticate/authorize and rate-limit management operations using repository
  conventions. Keep control node-local with restrictive permissions.
- Validate archive member paths, file count, expanded sizes, checksums and
  schema before import. No executable hooks or executable MIB content.

SHA-256 detects corruption against a trusted manifest; it does not authenticate
an archive supplied by an untrusted party or provide confidentiality. Use an
approved trusted source and transfer process; a checksum inside an archive
alone does not prove its origin.

This decision applies only to capture files and archives. Existing SNMPv3
credential-store encryption and HA authentication/TLS requirements remain
unchanged. Decrypting an externally encrypted archive, if used, does not
decrypt SNMPv3 payloads; original/test credentials are provisioned separately.

## 8. Lab Replay Contract

Each run references an immutable session ID/content digest and creates a new
run ID/report. The original recording is never modified.

Require an explicit lab configuration/destination allowlist, preview the
effective filters/routes/destinations and reject destinations outside that
allowlist, including redirection destinations. No implicit reuse of production
configuration. Keep the existing safety gate, but do not treat it as sufficient.
Infrastructure egress restrictions provide a second boundary.

Reuse pipeline replay for the initial feature. It tests parsing, filtering,
routing and forwarding, not reception from a real network device. Sending
packets across the network into a test receiver is a distinct future mode.

Provide rate-limited playback with explicit timing policies: original timing
or compressed idle gaps with a configured maximum. A safe bounded rate is the
default; unbounded playback must not be the default for managed scenarios.
Expose repeat count and cancellation without changing original timestamps.

SNMP version behavior:

| Version/mode | Contract |
|---|---|
| v1/v2c | Preserve original payload for authorized lab replay; communities remain sensitive |
| v3 original bytes | Faithful evidence/pipeline input; no promise that an NMS will accept aged USM state |
| v3 regenerated test identity | Decrypt/verify with authorized original credentials, preserve event data, generate with separately provisioned lab credentials and a distinct test engine identity |

SNMPv3 regeneration must implement standards-correct authentication, privacy,
engine boots/time and salt/nonce handling across process restarts. It must not
reuse the real device's identity as a new independent engine or silently fall
back to original bytes if regeneration fails. Keep existing supported protocol
constraints; do not invent a 3DES implementation.

Release acceptance includes representative real receiver interoperability for
v3, not just self-decryption tests. First-release v3 support is not complete
until these criteria pass.

Reports distinguish packets read, datagrams reconstructed, selected/skipped,
injected, processing/forwarding failures, cancellation and pending work.
Queue insertion is not successful delivery. State clearly that UDP send success
does not prove NMS acceptance. Keep test metrics/files isolated from the live
daemon and verify isolation through downstream processing.

## 9. Operator Interface

Capture commands below are implemented by Phases 1/2; `replay session` is
implemented by the approved Phase 3 scope documented above:

```text
trapninja capture start --name router-link-test --source 192.0.2.10 --source 198.51.100.0/28 --interface eth0 --ports 162,1162 --duration 4h
trapninja capture status <session-id>
trapninja capture stop <session-id>
trapninja capture list
trapninja capture show <session-id>
trapninja capture export <session-id> --output <approved-path>
trapninja capture import <archive>
trapninja capture delete <session-id> --yes
trapninja capture pin <session-id>
trapninja capture unpin <session-id>
trapninja capture prune
trapninja replay session <session-id> --test-profile <profile> --dry-run
trapninja replay session <session-id> --test-profile <profile>
```

Deletion requires confirmation and refuses active sessions. Management returns
structured JSON as well as operator-readable status. Preserve existing
`replay run` behavior; no new legacy flat flags.

Configuration belongs in a genuinely loaded and validated capture-session
configuration, `/etc/trapninja/capture_sessions.json`, not ignored
fields added to the existing compatibility capture template. Configure storage
root, maximum duration/bytes, disk reserve, permitted interfaces and retention.
Defaults and actual Phase 2 behavior are documented above; review resource
limits against target-host sizing before deployment.

## 10. Observability, Deployment and Acceptance

Expose node-local active-session status, recorded packets/bytes, backend drops,
write/finalization failures and last stop reason. Use low-cardinality metrics
and atomic textfile writes from the controller; avoid a forever-growing session
ID label. Failures are counted, logged at WARNING or above and surfaced through
Prometheus. If backend drop information is unavailable, report quality unknown.

No automatic capture migration or archive synchronization on HA failover.
Capture records packets arriving on the selected node regardless of its HA
role. Both nodes may independently capture, but their recordings are not merged
or treated as identical feeds. The HA state machine remains unchanged.

The separate deployment repository must provision the optional backend,
supervision, least-privilege capture permissions, restricted storage, approved
secure transfer, resource limits and lab egress controls. Provision encryption
only where site policy requires it. No runtime pip/network installation.

Implementation phases, each subject to approval:

1. Implemented: capture backend/controller, filtering, bounded storage,
   stop/recovery and manifest lifecycle.
2. Implemented: catalogue, inspection, validated archive transfer and retention controls.
3. Implemented: safe lab session replay, timing/rate controls, existing v3-to-v2c
   processing and reports. V3 output/test-identity regeneration is deferred.

Test capture during normal forwarding and HA role changes without modifying
arbitration. Cover explicit stop/timeout, quiet devices, disk full, recorder
crash, saturation, interrupted files, recapture exclusion, VLAN/fragments,
archive attacks, v1/v2c/v3 and absent/wrong credentials. Mock capture/network
backends in unit tests; perform real capture and receiver tests only in a lab.

Before release, compare forwarding latency, throughput, queue drops and resource
use with capture disabled/enabled at representative load. Approve measurable
regression thresholds before implementation; do not infer zero impact merely
from process isolation.

Phase 1 introduces minor release 0.11.0 with matching changelog, defaults and
operator guidance. Phase 2 introduces 0.12.0. The approved Phase 3 scope
introduces 0.13.0; strict v3 output regeneration requires a later approved change.
