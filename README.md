# TrapNinja

**High-Performance SNMP Trap Forwarder for Telecommunications Networks**

TrapNinja is an enterprise-grade SNMP trap forwarding system designed for telecommunications environments requiring 99.999% availability. It handles trap volumes from steady-state operations to burst scenarios of 100,000+ traps during network events.

At Sky, TrapNinja forwards network-element traps to the **Comarch Fault
Management platform**. The production feed targets **two Prod, two Prod DR and
two Stage Comarch servers**. Sources include
Cisco ASR/NCS routers, Nokia 7750SR systems and Broadband Network Gateways (BNGs).

## Features

- **High-Performance Processing**: Designed for high-volume trap feeds; validate throughput on target hardware
- **High Availability**: Primary/Secondary deployment with configurable heartbeat and failover timing
- **Configuration-Based Routing**: Filter and route traps to Comarch destinations by IP or OID
- **IP/OID Filtering**: Block unwanted traps at the forwarder level
- **Trap Caching**: Optional Redis-based retention/replay; disabled in the current container profile
- **SNMPv3 Support**: Decrypt SNMPv3 traps and forward as SNMPv2c
- **Prometheus Metrics**: Comprehensive monitoring and alerting
- **eBPF Acceleration**: Optional kernel-level packet filtering

## Production Deployment

```bash
# From the gnoa-network-assurance-automation-ansible checkout:
bash run_playbook.sh samplicator playbooks/trapninja/deploy_container.yaml stage
```

The wrapper prompts for the Ansible Vault password. The playbook then prompts
for the TrapNinja branch; press Enter to use the branch configured for that
inventory, or enter a branch/tag explicitly. Replace `samplicator` and `stage`
with the required host-group limit and inventory environment (`prod`, `stage`,
or `dev`).

Production deployment is Ansible-managed rootful Podman on RHEL 8.10 x86_64.
Python 3.12, application code and Python dependencies are in the OCI image;
the host supplies configuration, persistent storage, BCC and kernel support.
The CLI wrapper uses `podman exec`, while systemd manages the foreground daemon
through a Quadlet. Do not install production dependencies manually with `pip`.
See [docs/INSTALL.md](docs/INSTALL.md) for prerequisites and verification.

## Container Deployment

The repository includes an OCI `Dockerfile` and a rootful Podman Quadlet
for RHEL 8.10. Build and runtime requirements, including host kernel headers,
host networking, and the optional eBPF capability, are documented in
[docs/CONTAINER.md](docs/CONTAINER.md). Concourse and Harbor publishing are
handled outside this repository.

## Repository Structure

```
trapninja/
├── src/                    # Deployable source code
│   ├── trapninja.py        # Main entry point
│   ├── trapninja/          # Python package
│   │   ├── cli/            # Command-line interface modules
│   │   ├── cache/          # Redis caching module
│   │   ├── core/           # Core types and constants
│   │   ├── ha/             # High Availability module
│   │   ├── processing/     # Packet processing
│   │   ├── stats/          # Statistics collection
│   │   └── ...             # Other modules
│   ├── config/             # Default configuration files
│   └── VERSION             # Version file
├── dev/                    # Development files (not deployed)
│   ├── requirements.txt    # Full dependencies
│   ├── requirements-minimal.txt  # Minimal dependencies
│   ├── CHANGELOG.md        # Change history
│   ├── scripts/            # Development scripts
│   ├── tests/              # Test files
│   └── tools/              # Development tools
├── docs/                   # Documentation (not deployed)
│   ├── USER_GUIDE.md
│   ├── INSTALL.md
│   ├── CLI.md
│   └── ...
├── README.md               # This file
└── .gitignore
```

## Installation

### Requirements

- Container target: RHEL 8.10 x86_64, rootful Podman with Quadlet support
- Matching host kernel development packages, BCC and tcpdump
- Python 3.12 inside the image; no host virtualenv is required
- Approved raw-capture/eBPF capabilities and SELinux policy

### Production Installation

Use the Ansible deployment command above after provisioning host prerequisites.
Build and publish the image before deployment; qualify the exact image digest
on the target host. See [docs/CONTAINER.md](docs/CONTAINER.md).

### Developer Package Build (Not Used for Production)

```bash
# Clone and build
git clone <repository-url>
cd trapninja
pip3.12 install --break-system-packages build
python3.12 -m build

# Install built wheel
pip3.12 install --break-system-packages dist/trapninja-*.whl
```

### Development Installation

```bash
# Clone repository
git clone <repository-url>
cd trapninja

# Install from requirements (all features)
pip3.12 install --break-system-packages -r dev/requirements.txt

# Or install in editable mode
pip3.12 install --break-system-packages -e ".[dev]"
```

In the container deployment, libpcap and Python dependencies are image-owned;
BCC, matching kernel headers, shared libraries and tcpdump are host-provided.
The Dockerfile resolves dependency ranges at build time and records the result
in `/opt/trapninja-requirements.freeze`. Redis caching is disabled in the
current runtime profile.

See [docs/INSTALL.md](docs/INSTALL.md) for detailed installation instructions.

## Usage

```bash
trapninja daemon status
trapninja stats summary
```

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for complete usage instructions.

## Deployment

Production deployment is driven by playbooks in the separate
`gnoa-network-assurance-automation-ansible` repository. Its
`playbooks/trapninja/deploy_container.yaml` installs the CLI wrapper and Quadlet,
supplies host configuration and pulls the image. The image contains
`src/trapninja/` and `src/VERSION`, not runtime configuration or development tests.

Persistent host mounts hold configuration, logs, metrics and captures.
The host network namespace is shared; there is no container port-publishing
layer. Image or Quadlet changes require container recreation. Upgrade HA nodes
one at a time, starting with the secondary.

The former `deploy_code.yaml` host-virtualenv workflow is a separate legacy
installation, not the current container build or deployment process.

## Configuration

Configuration files are stored in `/etc/trapninja/` (production) or `./config/` (development):

| File | Purpose |
|------|---------|
| `trapninja.json` | Main config (interface, bind_address, capture mode) |
| `destinations.json` | Forward destinations |
| `blocked_ips.json` | Blocked source IPs |
| `blocked_traps.json` | Blocked OIDs |
| `ha_config.json` | High Availability settings |
| `cache_config.json` | Redis cache settings |
| `metrics_config.json` | Active metrics export interval, directory and labels |
| `diagnostics_config.json` | Pipeline timing diagnostics (restart required) |
| `stats_config.json` | Legacy reference; not read by daemon startup |

Review [docs/CONFIG.md](docs/CONFIG.md) for all shipped defaults, examples and
legacy settings. HA uses TLS by default and always requires a shared secret
when enabled; see [docs/HA.md](docs/HA.md#authenticated-ha-channel).

## Documentation

| Document | Description |
|----------|-------------|
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Operations guide with examples |
| [docs/INSTALL.md](docs/INSTALL.md) | Detailed installation instructions |
| [docs/CONTAINER.md](docs/CONTAINER.md) | Image build, Quadlet deployment, lifecycle and acceptance checks |
| [docs/CLI.md](docs/CLI.md) | Complete CLI reference |
| [docs/CONFIG.md](docs/CONFIG.md) | Active configuration and legacy-file limitations |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, directory structure, and deployment |
| [docs/HA.md](docs/HA.md) | High Availability configuration |
| [docs/CONFIG_SYNC.md](docs/CONFIG_SYNC.md) | HA shared-file synchronization and authority |
| [docs/REPLAY.md](docs/REPLAY.md) | Capture-file replay and safety controls |
| [docs/TRAP_CAPTURE.md](docs/TRAP_CAPTURE.md) | Named recordings, archives, retention and managed lab session replay |
| [docs/CACHE.md](docs/CACHE.md) | Trap caching and replay |
| [docs/METRICS.md](docs/METRICS.md) | Prometheus metrics reference |
| [docs/GRANULAR_STATS.md](docs/GRANULAR_STATS.md) | Per-IP/OID statistics |
| [docs/SNMPV3_CREDENTIALS.md](docs/SNMPV3_CREDENTIALS.md) | SNMPv3 decryption setup |
| [docs/SECURITY.md](docs/SECURITY.md) | Security measures and CWE remediation |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Common issues and solutions |
| [docs/DOCUMENTATION_INDEX.md](docs/DOCUMENTATION_INDEX.md) | All current references and historical/design records |

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Network Elements                          │
│           Cisco ASR/NCS, Nokia 7750SR, BNG devices            │
└─────────────────────┬───────────────────────────────────────┘
                      │ SNMP Traps (UDP 162)
                      ▼
┌─────────────────────────────────────────────────────────────┐
│                     TrapNinja                                │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐    │
│  │ Capture  │→ │ Filter   │→ │ Route    │→ │ Forward  │    │
│  │ (eBPF/   │  │ (IP/OID) │  │ (Service)│  │ (UDP)    │    │
│  │  Scapy)  │  │          │  │          │  │          │    │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘    │
│        │              │             │             │          │
│        └──────────────┴─────────────┴─────────────┘          │
│                           │                                  │
│                    ┌──────┴──────┐                          │
│                    │ Redis Cache │                          │
│                    └─────────────┘                          │
└─────────────────────────────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────┐
│               Comarch Fault Management                       │
│           2 Prod + 2 Prod DR + 2 Stage servers                 │
└─────────────────────────────────────────────────────────────┘
```

Destination addresses, ports and routing are deployment configuration; these
six downstream servers are distinct from the TrapNinja HA nodes. Redis in the diagram is optional and
disabled in the current container profile.

## Performance

These are sizing/design targets, not verified guarantees for every deployment.
Measure throughput, memory use and failover timing on the target environment.
Default HA timeout plus failover delay is about 5 seconds, not sub-3 seconds.

| Metric | Value |
|--------|-------|
| Sustained throughput | 10,000+ traps/second |
| Burst handling | 100,000 traps |
| Queue capacity | 200,000 packets |
| HA failover time | Sub-3-second target; depends on configured timeout, delay and scheduling |
| Memory footprint | ~100-500 MB |

## Version

Current version is read from `src/VERSION` (currently 0.13.4 Beta).

See [dev/CHANGELOG.md](dev/CHANGELOG.md) for version history.

## License

Proprietary - Internal Use Only
