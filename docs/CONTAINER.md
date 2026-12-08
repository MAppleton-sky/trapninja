# Container Deployment

TrapNinja's container image targets RHEL 8.10 x86_64 and Python 3.12. It is
built from the repository with Podman or another OCI-compatible builder, then
run by rootful Podman on the RHEL host. This repository provides the image
definition and a systemd Quadlet example; image publishing and pipeline
configuration are managed outside this repository. This is the current
production deployment path; the host-virtualenv installation is legacy.

## Build and deployment ownership

| Layer | Owner and inputs |
|---|---|
| Image build | This repository's `Dockerfile`, `src/trapninja/`, `src/VERSION` and `dev/requirements-rhel8-runtime.txt` |
| Build/publish pipeline | External Concourse/registry configuration; publish the completed image before deploying |
| Host provisioning | Podman/Quadlet, BCC, kernel development packages, tcpdump, SELinux and firewall policy |
| Production deployment | External `gnoa-network-assurance-automation-ansible` repository, `playbooks/trapninja/deploy_container.yaml` and its `templates/trapninja.container.j2` |
| Runtime | systemd owns the rootful container; the host CLI wrapper executes commands inside it |

The in-repository Ansible play and static Quadlet are examples, not copies of
the external deployment pipeline. Check their image reference and settings
before use. The external container playbook currently defaults to restarting
changed inputs; the in-repository example defaults to no automatic restart.
Do not assume the examples enforce the external deployment's rollout policy.

From the automation repository:

```bash
bash run_playbook.sh samplicator playbooks/trapninja/deploy_container.yaml stage
```

Replace the host limit/environment appropriately. The source branch supplies
configuration defaults; `trapninja_image` selects the already-built application.
The current external staging default uses a mutable `:stage` tag and pulls on
deployment. Use a reviewed version/digest for production and record the actual
running image ID; a source branch or CLI version alone does not identify the
image or resolved dependencies.

## What the image contains

- TrapNinja application code from `src/trapninja/`; runtime configuration is
  supplied by the host and is not copied into the image.
- The Python runtime dependencies, installed fresh from the package index at
  build time using the ranges in `dev/requirements-rhel8-runtime.txt` (so each
  build takes the newest compatible release). The resolved versions are
  recorded in the image at `/opt/trapninja-requirements.freeze`.
- One extra RPM, `libpcap` (installed with `dnf` at build time, so the build
  needs the UBI repositories): Scapy needs it to compile BPF capture filters.
  The UBI base image is pinned by its amd64 manifest digest.

The host supplies BCC, its shared libraries, and the running kernel. The
Quadlet mounts the host BCC Python package, shared-library directory, BCC
headers, and matching kernel headers read-only. Keep host BCC and kernel
packages updated and aligned with the running kernel.

The build context excludes all runtime configuration files; only the host
configuration mount supplies `/etc/trapninja`. The BCC mounts are host-owned
runtime inputs and are not covered by the image's Python dependency checks.

## Build

Build from the repository root:

```bash
podman build --file Dockerfile --tag localhost/trapninja:0.13.4 .
```

The file is named `Dockerfile` for compatibility with the shared Concourse
build task. Podman supports this filename directly; the image remains
OCI-compatible and does not require Docker to run.

The build requires access to the pinned UBI 8 Python 3.12 image, the UBI RPM
repositories (for `libpcap`) and PyPI or a mirror (`PIP_INDEX_URL`). Because
Python dependency versions are not pinned, builds on different days can differ; check
`/opt/trapninja-requirements.freeze` and run the SNMPv3 tests before promoting
an image. Update the pinned base digest through a reviewed
change after checking the new image and its advisories.

An air-gapped runtime does not require an air-gapped build: build against
approved repositories/mirrors, then deliver the finished image through the
approved registry or OCI archive transfer. Do not install packages into a
running production container. The old offline wheelhouse scripts belong to
host installation/development, not this Dockerfile's build process.

The build checks that the key libraries import and validates the foreground CLI
entry point. BCC is host-provided, so the build does not import it or load an
eBPF program; validate that integration on the target RHEL host.

Before publishing a release, scan the completed image against current
vulnerability data and deploy it by versioned tag or digest. The image scan
does not cover the BCC libraries, kernel or kernel headers bind-mounted from
the host; scan and patch those host packages through the RHEL host-management
process as well. This repository does not bundle an image scanner or pipeline.

## Host requirements

The image is self-contained for Python and its dependencies, but the RHEL
host VM must still provide the following. Nothing here is installed by the
image or by Podman itself.

| Requirement | Package / source | Why it is needed on the host |
|---|---|---|
| Podman 4.4+ (RHEL 8.10 ships 4.9) | `podman` | Runs the container and provides the Quadlet generator that turns `.container` files into systemd units |
| systemd | base OS | Manages the generated `trapninja.service` (start order, restart, journald logging) |
| BCC Python bindings | `python3-bcc` | Bind-mounted read-only into the container for eBPF capture |
| BCC tools and data | `bcc`, `bcc-tools` (provides `/usr/share/bcc`) | Bind-mounted read-only; also useful for diagnostics |
| Kernel headers for the running kernel | `kernel-devel-$(uname -r)`, `kernel-headers-$(uname -r)` | BCC compiles eBPF programs against them at runtime; they must match `uname -r` exactly |
| Host shared libraries | base OS `/usr/lib64` (includes BCC's `libbcc` and LLVM 17 libraries under `llvm17/lib`) | Bind-mounted read-only at `/opt/trapninja/host-lib64`; `LD_LIBRARY_PATH` includes both the mount root and its `llvm17/lib` subdirectory |
| Packet capture utility | `tcpdump` (with `-Q in` support) | Host binary bind-mounted read-only at `/opt/trapninja/host-bin/tcpdump`; an image wrapper at `/usr/sbin/tcpdump` runs it with the host `/usr/lib64` libraries (the recorder starts tcpdump with a minimal environment) |
| Host configuration | `/etc/trapninja/` | Supplied by the operator; never baked into the image. Mounted read-write so CLI changes persist |
| Log directory | `/var/log/trapninja/` | Persistent logs |
| Metrics directory | `/opt/metrics/` | Prometheus `.prom` and JSON output; read by the host's metrics collector |
| Capture sessions directory | `/var/lib/trapninja/captures` (root-owned, mode `0700`) | Pcap files and metadata for `capture start/list/show/export` commands |
| CLI wrapper | `/usr/local/bin/trapninja` | Runs CLI commands in the container via `podman exec` (see [CLI access](#cli-access)) |

Not required on the host: Python 3.12, a virtualenv, or `pip`
(all inside the image), Scapy and pysnmp (inside the image).

**Redis:** Optional and disabled by default. The Python `redis` client is not in
the image requirements, so `cache` and `failover replay` commands are not usable
in the image until that dependency and a Redis 5.0.3 server are added. See
[CACHE.md](CACHE.md).

Host ports to allow (adjust to your configuration):

| Port | Protocol | Purpose |
|---|---|---|
| 162 (or your configured listen ports) | UDP | Inbound SNMP traps |
| 60006 (`ha_config.json` `listen_port`) | TCP | HA peer heartbeat/sync, only when HA is enabled; restrict to the peer's address |

## Host preparation

1. Install Podman, BCC and the matching RHEL kernel development packages.
   Ensure `/lib/modules/$(uname -r)/build` resolves to the headers for the
   running kernel and the listed BCC paths exist:

   ```bash
   sudo dnf install -y podman bcc bcc-tools python3-bcc tcpdump \
     kernel-devel-$(uname -r) kernel-headers-$(uname -r)
   test -d /usr/lib/python3.6/site-packages/bcc
   test -d /usr/share/bcc
   ```

   The container uses these host BCC files through read-only mounts; they are
   not copied into the image. The host `/usr/lib64` directory is mounted at an
   alternate, read-only path for dynamic library resolution.
2. Create and populate the runtime configuration directory from the shipped
   defaults, then set the real interface, bind address, forwarding
   destinations, and any approved SNMPv3 credentials:

   ```bash
   sudo install -d -m 0750 /etc/trapninja /var/log/trapninja
   sudo install -d -m 0755 /opt/metrics
   git archive HEAD src/config | sudo tar -x -C /etc/trapninja --strip-components=2
   sudo chmod 0750 /etc/trapninja
   sudo chmod 0600 /etc/trapninja/*.json
   ```

   Set `"directory": "/opt/metrics"` in `/etc/trapninja/metrics_config.json`;
   the shipped default points at `/var/log/trapninja/metrics`. The directory
   must be one of the mounted writable paths (`/opt/metrics` or
   `/var/log/trapninja`); any other path is on the read-only root filesystem
   and metric writes will fail.

   Review every copied configuration file before enabling the service. Store
   credentials and secrets only in the protected host configuration directory;
   never add them to the image or repository.
3. Keep `capture_mode` set to `auto` to try eBPF first and use Scapy capture
   when eBPF cannot be initialized. Configure `interface` explicitly for
   production. For capture sessions (`trapninja capture start`), `tcpdump`
   must be installed on the host.

## Run with Podman (Quadlet)

Quadlet is Podman's systemd-native way to run containers: you drop a
declarative `.container` file into a systemd search path and Podman's
generator creates a matching `.service` unit on `daemon-reload`. It replaces
the older `podman generate systemd` approach, which is deprecated. It needs
no `podman run` wrapper scripts, and the container is managed with ordinary
`systemctl` and `journalctl`.

The shipped example is
[deploy/podman/trapninja.container](../deploy/podman/trapninja.container).
Rootful Quadlets live in `/etc/containers/systemd/` (rootless ones use
`~/.config/containers/systemd/`; rootless is not suitable here, see
[Runtime notes](#runtime-notes)).

Host networking lets TrapNinja see the host interfaces and avoids Docker-style
port publishing. The Quadlet drops all capabilities, then grants `NET_RAW`,
`SETUID` and `SETGID` for capture and tcpdump privilege dropping, plus `SYS_ADMIN`
by default for RHEL 8 eBPF. It uses a read-only root filesystem with explicit
writable configuration, log, metrics and capture mounts.

On RHEL 8 kernels, loading eBPF programs requires `SYS_ADMIN`. This is a broad
capability, so it is a deliberate, security-reviewed default: the Quadlets
include it together with an unlimited memlock ulimit. Remove these lines (or set
`trapninja_add_sys_admin: false`) for Scapy-only capture:

```ini
AddCapability=SYS_ADMIN
Ulimit=memlock=-1:-1
```

The RHEL 8 kernel (4.18) has no `CAP_BPF`, so `bpf()` needs `SYS_ADMIN`, and BPF
maps are charged to `RLIMIT_MEMLOCK`, hence the `Ulimit`. The log symptom is
`could not open bpf map: ports, error: Operation not permitted`. With the
Ansible play, `trapninja_add_sys_admin` now defaults to `true` and the template adds both lines (set it `false` for Scapy-only capture). The static example Quadlet includes them too.

Without that capability, the application still tries eBPF and reports its
failure before falling back to Scapy. Do not use `--privileged` as a shortcut.
Qualify the eBPF path, packet loss counters and fallback behavior on the target
RHEL kernel before production use.

Install the Quadlet and start the generated systemd service:

```bash
sudo install -D -m 0644 deploy/podman/trapninja.container \
  /etc/containers/systemd/trapninja.container
# Review Image= and apply the shutdown setting below before starting.
sudo systemctl daemon-reload
sudo systemctl start trapninja.service
sudo systemctl status trapninja.service
sudo journalctl -u trapninja.service
```

For another release or deployment-managed image, update the Quadlet's `Image=`
value to the versioned or digest-qualified image reference managed by your
deployment process. Avoid mutable tags such as `latest`.
Changes to the Quadlet require `systemctl daemon-reload` and a service restart.

Quadlet-generated units cannot be `systemctl enable`d; the `[Install]` section
of the `.container` file is applied automatically, so the service starts at
boot once the file is installed and `daemon-reload` has run. To check the
generated unit or catch syntax errors:

```bash
/usr/libexec/podman/quadlet -dryrun
```

### Quadlet key reference

| Key | Value | Purpose |
|---|---|---|
| `Image=` | `localhost/trapninja:0.13.4` | Versioned image; use a digest for production |
| `Network=host` | | See host interfaces and ports directly |
| `Volume=/etc/trapninja:...:rw,z` | | Config; writable so CLI changes persist; `z` relabels for SELinux |
| `Volume=/var/log/trapninja:...:rw,z` | | Logs persist on the host |
| `Volume=/opt/metrics:...:rw,z` | | Prometheus `.prom`/JSON metrics for the host collector |
| `Volume=/var/lib/trapninja/captures:...:rw,z` | | Capture session pcap files and metadata |
| `Volume=` BCC / `/lib/modules` / `/usr/src/kernels` | read-only | Host-provided eBPF toolchain |
| `ReadOnly=true`, `Tmpfs=` | | Read-only root; writable `/run` and `/tmp` plus explicit persistent mounts |
| `DropCapability=all`, `AddCapability=NET_RAW/SETUID/SETGID` | | Packet capture; `SETUID`/`SETGID` let the host `tcpdump` drop to its `tcpdump` account (uid/gid 72, created in the image) |
| `AddCapability=SYS_ADMIN`, `Ulimit=memlock=-1:-1` | | Default RHEL 8 eBPF support; broad capability requiring approval |
| `Volume=/usr/sbin/tcpdump:/opt/trapninja/host-bin/tcpdump:ro` | | Host `tcpdump` for `capture start` (run via the image wrapper) |
| `Exec=` (Ansible `trapninja_daemon_args`) | | Daemon flags such as `--shadow-mode`/`--mirror-mode`, fixed at deploy time |
| `NoNewPrivileges=true` | | Blocks privilege escalation |
| `[Service] Restart=on-failure` | | systemd restarts the container on crash |
| `PodmanArgs=--stop-timeout=30` | | Container SIGTERM grace period; use for the deployed RHEL Quadlet version |
| `[Service] TimeoutStopSec=45` | | Outer systemd stop deadline, separate from Podman's grace period |

### Shutdown timeout

The deployed RHEL Quadlet rejected `StopTimeout=30` as an unsupported
`[Container]` key. Pass the setting directly to Podman instead:

```ini
[Container]
PodmanArgs=--stop-timeout=30

[Service]
TimeoutStopSec=45
```

These are entries in the existing sections, not duplicate sections or a
complete unit. The external template preserves its optional memory limit:

```jinja2
PodmanArgs=--stop-timeout=30{% if trapninja_mem_limit %} --memory={{ trapninja_mem_limit }}{% endif %}
```

Remove the old conditional memory-only `PodmanArgs` block when using that line.
The external deployment template includes this setting; apply it to the
in-repository examples before deploying those. Edit the source Quadlet/template,
never `/run/systemd/generator/trapninja.service`.

Validate with `sudo /usr/libexec/podman/quadlet -dryrun`, reload systemd and check
`sudo systemctl show trapninja.service -p ExecStart --no-pager --full` for
`--stop-timeout=30`. The setting takes effect only when the container is
recreated; the first stop can still use the old 10-second deadline.

```bash
sudo podman inspect trapninja --format '{{.Config.StopTimeout}}'
```

Expected: `30`. During an approved subsequent restart, require graceful shutdown
without Podman's SIGTERM timeout warning or exit `137`. Exit `137` alongside
that warning is evidence of forced killing, not proof of an OOM event. If
shutdown still exceeds 30 seconds, investigate application cleanup rather than
continually increasing the deadline.

## Operations

```bash
sudo systemctl restart trapninja.service      # apply config or Quadlet changes
sudo systemctl stop trapninja.service
sudo journalctl -u trapninja.service -f       # container stdout/stderr
trapninja --help                              # CLI wrapper, see below
sudo podman ps --filter name=trapninja
tail -f /var/log/trapninja/*.log              # application logs on the host
```

### CLI access

The host has no TrapNinja or Python 3.12 install, and the daemon's control
socket (`/tmp/trapninja_control.sock`) is inside the container. Use the
wrapper [trapninja-cli](../deploy/ansible/files/trapninja-cli), installed as
`/usr/local/bin/trapninja` (the Ansible deployment playbook does this):

```bash
sudo install -m 0755 deploy/ansible/files/trapninja-cli /usr/local/bin/trapninja
trapninja stats summary
```

It runs `podman exec trapninja python -m trapninja.main "$@"`, so the full
hierarchical command set in [CLI.md](CLI.md) is available, uses `sudo` when
not run as root, and only allocates a TTY for interactive use so it works in
scripts and pipes. Set `TRAPNINJA_CONTAINER` to use a different container name.
Set `TRAPNINJA_UNIT` if the systemd unit has a different name.

The daemon is the container's main process, owned by systemd, so lifecycle
commands differ: `daemon start|stop|restart` (without options) are mapped to
`systemctl start|stop|restart trapninja.service`; options such as
`--shadow-mode`, `--mirror-mode` or `--capture-mode` are rejected and must be
set with `trapninja_daemon_args` in the Ansible deployment, then restart;
`daemon foreground` is refused. `capture start` holds the `podman exec` session;
run `capture stop` from another terminal.

PID 1 in `daemon status` is expected: it is the daemon's PID inside the
container. Host PIDs differ. The control socket is in container `/tmp`, not host
`/tmp`; use the wrapper to query the live daemon.

### Filesystem and environment boundaries

CLI file arguments are evaluated inside the container. A host file in `/tmp`
or the current working directory is not automatically visible there. Writable
persistent paths in the standard template are:

| Container path | Host backing | Lifetime |
|---|---|---|
| `/etc/trapninja` | Config directory | Survives recreation; contains protected credentials/config |
| `/var/log/trapninja` | Log directory | Survives recreation |
| `/opt/metrics` | Metrics directory | Survives recreation; host collector reads it |
| `/var/lib/trapninja/captures` | Private capture directory | Survives recreation |
| `/run`, `/tmp` | Container tmpfs | Lost on recreation; bounded capacity |

Place approved capture imports/exports and replay inputs in a suitable mounted
private directory; apply the command's required ownership/mode rules. Do not put
credentials in metrics storage. Other root-filesystem paths are read-only.
Changing mounts requires a Quadlet update and container recreation.

The wrapper does not forward arbitrary host environment variables or the
host working directory into `podman exec`. Use documented CLI options or
explicitly approved container environment settings; exporting a variable on
the host does not automatically change the daemon or an exec command.

### Runtime changes (block / redirect)

`/etc/trapninja` is mounted read-write, so CLI changes such as blocking or
redirecting IPs and OIDs are written to the host's JSON files and survive
restarts and image upgrades. The daemon reloads these files, so changes take
effect within about 60 seconds without a restart:

```bash
trapninja filter block-ip 10.1.2.3
trapninja filter redirect-ip 10.0.0.1 --tag security
```

See [CLI.md](CLI.md) for the full filter command set (including OIDs).

### Capture sessions

Capture commands require `tcpdump` on the host and writable capture storage
mounted into the container:

```bash
# Start a 4-hour capture session on eth0 from specific sources
trapninja capture start --name my-session --source 192.0.2.10 \
  --source 198.51.100.0/28 --interface eth0 --ports 162,1162 --duration 4h

# List active and completed sessions
trapninja capture list

# Check status
trapninja capture status <session-id>

# Stop an active session
trapninja capture stop <session-id>

# Show summary and frame counts
trapninja capture show <session-id>

# Export to a portable archive
trapninja capture export <session-id> --output /var/lib/trapninja/captures/scenario.tar

# Prune and delete expired sessions
trapninja capture prune
trapninja capture prune --apply --yes
```

See [TRAP_CAPTURE.md](TRAP_CAPTURE.md) for complete capture documentation.
The export path above is persistent and visible on the host at the same path
with the standard mount. The capture controller and tcpdump run inside the
container; stop/finalize active recordings before container recreation.
Persistent files alone do not keep the recording process alive.

### Runtime changes

Consequences of writable mounts:

- A compromised container process can alter its own configuration, logs, and
  capture data; this is the trade-off for live operator changes. The root
  filesystem stays read-only, but the default RHEL 8 eBPF setup also retains
  the broad `SYS_ADMIN` capability alongside `NET_RAW`, `SETUID` and `SETGID`.
- The external deployment seeds missing defaults, preserving runtime changes,
  but renders destinations and HA configuration when their inventory variables
  are supplied. Coordinate Ansible authority with CLI changes and HA sync.
  The in-repository example instead exposes `trapninja_config_force` (default
  `false`); it is not the external playbook's configuration-management contract.
- In an HA pair, runtime changes apply to the node they were run on unless
  config sync is configured; see [CONFIG_SYNC.md](CONFIG_SYNC.md).

### Upgrade and rollback

1. Build or pull the new versioned image on the host.
2. Edit `Image=` in `/etc/containers/systemd/trapninja.container`.
3. `sudo systemctl daemon-reload && sudo systemctl restart trapninja.service`.
4. Verify with `journalctl` and the status/stats commands.
5. To roll back, restore the previous `Image=` value and repeat step 3.

For Ansible-managed hosts, change the inventory image reference and redeploy
rather than leaving a manual Quadlet edit that the next deployment overwrites.
The external playbook pulls even an existing tag and compares local/running
image IDs. If a pull fails but an image exists locally, it warns and may use
that older image; verify the running ID, not just successful deployment output.
Back up protected persistent configuration before changes; an image rollback
does not undo CLI/configuration edits or recreate lost runtime state.

A legacy `/etc/systemd/system/trapninja.service` overrides a generated Quadlet
unit. Migration requires approved removal of that legacy service; use the
external playbook's `trapninja_remove_legacy_service` option deliberately.

When running an HA pair, upgrade the secondary first, confirm it is healthy,
then fail over and upgrade the primary. Do not restart both nodes together.

### SELinux

Keep SELinux enforcing. The `:z` volume option relabels `/etc/trapninja` and
`/var/log/trapninja` so the container can use them; do not apply `:z` to the
BCC, `/lib/modules` or `/usr/src/kernels` mounts, because relabelling system
directories is unsafe. If eBPF loading is denied, inspect with
`sudo ausearch -m avc -ts recent` and raise a reviewed policy change rather
than setting SELinux to permissive.

## Troubleshooting

| Symptom | Check |
|---|---|
| Service not generated | `daemon-reload` was run; the file ends in `.container`; run the Quadlet dry-run above |
| `Unit trapninja.service not found` | File is not in `/etc/containers/systemd/` |
| `unsupported key 'StopTimeout'` | Remove that key and use `PodmanArgs=--stop-timeout=30`; validate on the installed Quadlet version |
| SIGTERM timeout followed by exit `137` | Check generated `ExecStart`, running container stop timeout and application shutdown logs |
| Old image/code still running | Check running image ID and version; reload/recreate after changes, and review pull-failure warnings |
| Host file not found by CLI | File must be available through a container mount; host `/tmp` and working directory are not shared |
| `could not open bpf map ... Operation not permitted` | Check `SYS_ADMIN`, `Ulimit=memlock=-1:-1` and SELinux policy; this message alone does not prove headers are correct |
| Falls back to Scapy | `uname -r` matches installed `kernel-devel`; BCC paths exist; consider whether `SYS_ADMIN` is approved |
| BCC cannot find `libclang-cpp.so.17` | On RHEL 8.10, verify `/usr/lib64/llvm17/lib/libclang-cpp.so.17` and `libLLVM-17.so` exist on the host. The Quadlet's `LD_LIBRARY_PATH` must include `/opt/trapninja/host-lib64/llvm17/lib`; redeploy the Quadlet, reload systemd and restart the service. No image rebuild is needed for this search-path change |
| BCC cannot find kernel headers or reports `chdir(.../build)` failure | Install `kernel-devel-$(uname -r)` on the host. Verify `test -d /lib/modules/$(uname -r)/build` succeeds on both host and container, including the symlink target under `/usr/src/kernels`. BCC may attempt `modprobe` as a fallback; adding it to the container does not fix a missing development tree |
| Permission denied on config/logs | SELinux label (`ls -Z`); the `:z` option; directory ownership and mode |
| No traps received | Host firewall allows UDP 162; `interface` and bind address are correct; `capture_mode` |
| HA peer unreachable | TCP `listen_port` open between nodes; shared secret length (32+ bytes) matches |

## Runtime notes

- The Quadlet uses rootful Podman because raw packet capture and eBPF require
  host-level networking and capabilities. The service does not use
  `--privileged`.
- Host configuration is mounted read-write at `/etc/trapninja`; logs persist
  under `/var/log/trapninja`, metrics under `/opt/metrics`, and capture
  session data under `/var/lib/trapninja/captures`. The PID and runtime-version
  files live in the container's temporary `/run`.
- The host's `/lib/modules` and `/usr/src/kernels` mounts are read-only and
  required for BCC's kernel-header discovery.
- With host networking, firewall policy and configured bind addresses apply
  to the host network namespace. Review [SECURITY.md](SECURITY.md) before
  exposing listeners.
- Redis remains optional. See [CACHE.md](CACHE.md) for cache and replay
  configuration when enabled.
- Validate eBPF operation and throughput on RHEL 8.10. A successful image build
  does not prove that the running kernel, SELinux policy, capabilities, headers
  or selected interface permit eBPF attachment.

## Deployment acceptance checks

The current Sky production feed targets Comarch Fault Management: two Prod,
two Prod DR and two Stage servers. These are downstream destinations, not
TrapNinja replicas. Include BNG-originated traps in source coverage alongside
Cisco ASR/NCS and Nokia 7750SR. Verify each configured Comarch receiver's
delivery and acceptance independently; do not treat DR/Stage as HA-only feeds.

Run read-only checks first; failure injection, reboot and traffic tests require
staging or an approved maintenance/HA-standby window.

```bash
sudo systemctl show trapninja.service -p ActiveState -p SubState -p NRestarts -p Result
sudo podman stats --no-stream trapninja
trapninja daemon status
trapninja stats summary
trapninja metrics show
trapninja metrics config
sudo podman inspect trapninja --format \
  'network={{.HostConfig.NetworkMode}} readonly={{.HostConfig.ReadonlyRootfs}} stop_timeout={{.Config.StopTimeout}}'
sudo journalctl -u trapninja.service --no-pager -l -n 100
```

Require host networking, read-only root, the intended image/version and a
30-second stop timeout. Check application startup logs for actual eBPF
attachment or explicit fallback; `capture_mode=auto` and an active systemd
unit are not readiness/forwarding proofs.

| Test | Required evidence |
|---|---|
| Basic forwarding | Unique test traps arrive at a controlled receiver with expected content/count; counters alone do not prove UDP delivery |
| SNMPv3 | Authorized credentials decrypt/convert; verify intended encrypted passthrough when no credentials exist and explicit failure when configured credentials fail |
| Metrics | Files refresh in the mounted directory; host node_exporter reads them without parse errors |
| Persistence | Approved CLI changes and finalized captures survive recreation; redeploy does not unexpectedly replace runtime-managed files |
| Capture integration | Host tcpdump loads through the wrapper, short recording finalizes/exports and permissions remain private |
| Lifecycle | Normal stop/restart, host reboot, image upgrade and rollback restore service and verified delivery |
| Load/fallback | Representative bursts and deliberately tested capture fallback have measured latency, loss, duplicates and resource usage |
| HA, when enabled | One node forwards at a time; measure destination-side gap/duplicates during approved failover; do not assume cache recovery in this image profile |

Record image ID/digest, dependency freeze, host kernel/BCC versions, active
capture mode and test results. Build imports and `systemctl is-active` are
necessary checks, not end-to-end acceptance.
