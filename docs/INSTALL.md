# TrapNinja Installation Guide

This guide covers production deployment on RHEL 8.10 and development or recovery
installation on compatible systems. **Production deployment is performed by the
Ansible playbook; do not manually `pip install` into the system Python.**

For the OCI image and rootful Podman deployment path, see
[CONTAINER.md](CONTAINER.md).

## Production Deployment (Ansible)

Run the wrapper from the `gnoa-network-assurance-automation-ansible` checkout:

```bash
bash run_playbook.sh samplicator playbooks/trapninja/deploy_code.yaml stage
```

Arguments are the inventory host-group limit, playbook path, and inventory
environment (`prod`, `stage`, or `dev`). The wrapper asks for the Ansible Vault
password. The playbook then asks which TrapNinja branch or tag to deploy; press
Enter to use the branch configured for that inventory, or enter a specific
release branch/tag.

The playbook performs the production installation:

- Installs Python 3.12 and creates the dedicated environment at
    `/opt/trapninja-venv/`.
- Transfers the RHEL 8.10 x86_64 wheelhouse from the selected TrapNinja branch,
    verifies `SHA256SUMS`, and installs `requirements.lock` with `--no-index`.
- Checks the Python version, dependency consistency, and required imports.
- Deploys application source to `/opt/trapninja/`, configuration to
    `/etc/trapninja/`, the CLI wrapper, and the systemd service.
- Records the deployed branch, Python version, and dependency-lock checksum in
    `/opt/trapninja/.deployed_version`.

Redis caching is disabled in the current runtime profile. The playbook does not
upgrade or replace the host's Redis Server 5.0.3 packages. BCC, libpcap, and
matching kernel support are host prerequisites managed by the site's base
provisioning, not installed by this application playbook.

After deployment, verify the managed interpreter and daemon status:

```bash
/opt/trapninja-venv/bin/python --version
/opt/trapninja-venv/bin/python -m pip check
trapninja daemon status
cat /opt/trapninja/.deployed_version
```

`trapninja daemon status` shows both the installed CLI version and the version
recorded by the running daemon. If the running version is `unknown`, restart the
daemon once with the newly deployed code so it writes runtime version metadata.

For an upgrade or rollback, rerun the same playbook and select the desired
branch/tag at its prompt. The wheelhouse and application source are taken from
that same branch/tag.

### Optional Named Capture Sessions (0.12.0)

[Named capture sessions](TRAP_CAPTURE.md#phase-1-implementation-0110) run in a
separate foreground controller; they are not started by the forwarding daemon.
Before enabling this feature, update the separate deployment repository to:

- Provision the native `tcpdump` package offline, with ingress-only `-Q in`
  support, and grant only the capture privileges required by the site.
- Deploy `capture_sessions.json` with approved interfaces, disk limits and
  paths; provision capture storage as 0700 owned by the controller identity.
- Provision a metrics directory owned by that identity and not group/world
  writable, readable by the node_exporter textfile collector.
- For unattended recording, provide a separate foreground systemd unit with
  `KillMode=control-group` and a stop timeout of at least 15 seconds plus
  checksum/finalization time. Stop the old unit before restarting an interrupted
  recording; automatic restart must not silently create a replacement scenario.

Qualify privileges, VLAN/fragment capture and impact on live forwarding under
representative load on RHEL before production use. No new Python dependency or
BCC binding is required for recording. Phase 2 inspection/archives/retention
also require no new Python dependency. Deploy `retention_days: 0` unless an
age-based policy is approved, provision private archive/staging capacity and
approved SFTP/SCP transfer, and run pruning only through explicitly approved
operator automation. There is no automatic deletion worker. Managed lab-session
replay remains outside Phases 1/2.

## Development or Manual Recovery Installation

The remaining manual installation instructions are for development, diagnosis,
or emergency recovery only. They are not the normal production deployment path.

## Building from Source

To build your own package:

```bash
# Clone repository
git clone <repository-url>
cd trapninja

# Install build tools
pip3.12 install --break-system-packages build

# Build package (creates dist/trapninja-x.x.x-py3-none-any.whl)
python3.12 -m build

# Install from built wheel
pip3.12 install --break-system-packages dist/trapninja-*.whl
```

## Development Installation

For active development with editable install:

```bash
# Clone repository
git clone <repository-url>
cd trapninja

# Install in editable mode with dev dependencies
pip3.12 install --break-system-packages -e ".[dev]"
```

## Manual Host Setup (Development or Recovery Only)

### 1. System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| OS | RHEL 8.4+ / CentOS 8 / Rocky 8 | RHEL 8.10 |
| Python | 3.12+ | 3.12.x |
| Kernel | 4.18+ | 4.18+ (RHEL 8 default) |
| Memory | 512 MB | 2 GB+ |
| CPU | 1 core | 4+ cores |

### 2. Install System Packages

#### RHEL 8 / CentOS 8 / Rocky 8

```bash
# Enable required repositories
sudo dnf install -y epel-release

# Core packages (required)
sudo dnf install -y \
    python3.12 \
    python3.12-pip \
    python3.12-devel \
    libpcap \
    libpcap-devel \
    gcc

# Redis (optional - for trap caching/replay)
sudo dnf install -y redis
sudo systemctl enable redis
sudo systemctl start redis

# eBPF acceleration (optional - for kernel 4.18+)
sudo dnf install -y \
    bcc \
    bcc-tools \
    python3-bcc \
    kernel-devel-$(uname -r) \
    kernel-headers-$(uname -r)
```

#### RHEL 9 / Rocky 9 / AlmaLinux 9

Confirm Python 3.12 packages are available from the enabled repositories before
using the commands below; availability can vary by repository configuration.

```bash
# Enable required repositories
sudo dnf install -y epel-release

# Core packages
sudo dnf install -y \
    python3.12 \
    python3.12-pip \
    python3.12-devel \
    libpcap \
    libpcap-devel \
    gcc

# Redis (optional)
sudo dnf install -y redis
sudo systemctl enable redis
sudo systemctl start redis

# eBPF acceleration (optional)
sudo dnf install -y \
    bcc \
    bcc-tools \
    python3-bcc \
    kernel-devel \
    kernel-headers
```

### 3. Install Python Packages

#### Standard Installation (Internet Access)

```bash
# Install all dependencies (requirements file is in dev/ directory)
pip3.12 install --break-system-packages -r dev/requirements.txt

# Or install individually:

# Required
pip3.12 install --break-system-packages scapy

# Optional - Redis caching
pip3.12 install --break-system-packages redis

# Optional - SNMPv3 decryption
pip3.12 install --break-system-packages pysnmp 'pyasn1>=0.6.5' cryptography pycryptodome
```

#### Air-Gapped Installation (No Internet)

**Option 1: Pre-built wheel (Recommended)**

On a machine with internet access:

```bash
# Clone and build TrapNinja wheel
git clone <repository-url>
cd trapninja
pip3.12 install --break-system-packages build
python3.12 -m build --wheel

# Download all dependencies
mkdir -p /tmp/trapninja-offline
cp dist/*.whl /tmp/trapninja-offline/
pip3.12 download -d /tmp/trapninja-offline \
    scapy redis pysnmp 'pyasn1>=0.6.5' cryptography pycryptodome

# Create tarball
cd /tmp
tar czvf trapninja-offline.tar.gz trapninja-offline/
```

On the air-gapped system:

```bash
# Transfer trapninja-offline.tar.gz to the system, then:
tar xzvf trapninja-offline.tar.gz
pip3.12 install --break-system-packages --no-index \
    --find-links=/path/to/trapninja-offline/ \
    trapninja
```

**Option 2: Manual dependency download**

On a machine with internet access:

```bash
# Download packages
mkdir -p /tmp/trapninja-packages
pip3.12 download -d /tmp/trapninja-packages \
    scapy \
    redis \
    pysnmp \
    'pyasn1>=0.6.5' \
    cryptography \
    pycryptodome

# Create tarball
cd /tmp
tar czvf trapninja-packages.tar.gz trapninja-packages/
```

On the air-gapped system:

```bash
# Transfer trapninja-packages.tar.gz to the system, then:
tar xzvf trapninja-packages.tar.gz
pip3.12 install --break-system-packages --no-index \
    --find-links=/path/to/trapninja-packages/ \
    scapy redis pysnmp 'pyasn1>=0.6.5' cryptography pycryptodome
```

### 4. Verify Installation

```bash
# Check Python version
python3.12 --version

# Verify required packages
python3.12 -c "import scapy; print(f'Scapy: {scapy.VERSION}')"

# Verify optional packages
python3.12 -c "import redis; print(f'Redis: {redis.__version__}')" 2>/dev/null || echo "Redis: Not installed"
python3.12 -c "import pysnmp; print(f'PySNMP: Available')" 2>/dev/null || echo "PySNMP: Not installed"
python3.12 -c "from bcc import BPF; print('BCC: Available')" 2>/dev/null || echo "BCC: Not installed"

# Test Redis connection (if installed)
redis-cli ping
```

### 5. Create Required Directories

```bash
# Create directories
sudo mkdir -p /etc/trapninja
sudo mkdir -p /var/log/trapninja/metrics
sudo mkdir -p /var/run/trapninja

# Set permissions (adjust user as needed)
sudo chown -R root:root /etc/trapninja
sudo chmod 750 /etc/trapninja
sudo chown -R root:root /var/log/trapninja
sudo chmod 755 /var/log/trapninja
```

### 6. Initial Configuration

```bash
# Copy example configuration files from the repository
cp config.example/*.json /etc/trapninja/

# Create minimal destinations.json
cat > /etc/trapninja/destinations.json << 'EOF'
[
    ["192.168.1.100", 162]
]
EOF

# Verify configuration (run from src directory)
cd src
python3.12 -O trapninja.py config validate
```

## Package Dependencies Summary

### Required

| Package | Purpose | Install Command |
|---------|---------|-----------------|
| scapy | Packet capture/forwarding | `pip3.12 install --break-system-packages scapy` |
| libpcap | Packet capture library | `dnf install libpcap libpcap-devel` |

### Optional

| Package | Purpose | Install Command |
|---------|---------|-----------------|
| redis (Python) | Trap caching backend | `pip3.12 install --break-system-packages redis` |
| redis-server | Redis daemon | `dnf install redis` |
| pysnmp | SNMPv3 decryption | `pip3.12 install --break-system-packages pysnmp` |
| pyasn1 | ASN.1 parsing for SNMP | `pip3.12 install --break-system-packages 'pyasn1>=0.6.5'` |
| cryptography | Credential encryption | `pip3.12 install --break-system-packages cryptography` |
| pycryptodome | SNMPv3 AES/DES decryption | `pip3.12 install --break-system-packages pycryptodome` |
| bcc/python3-bcc | eBPF acceleration | `dnf install bcc python3-bcc`; confirm the bindings support Python 3.12 |

## Feature Availability

| Feature | Required Packages | Notes |
|---------|-------------------|-------|
| Basic trap forwarding | scapy, libpcap | Core functionality |
| IP/OID filtering | scapy | Included in core |
| Service-based routing | scapy | Included in core |
| High Availability | scapy, Python ssl/OpenSSL with TLS 1.3 | TCP; mutual TLS by default plus a shared secret of at least 32 UTF-8 bytes |
| Trap caching/replay | redis, redis-server | Requires Redis 5.0+ |
| SNMPv3 decryption | pysnmp, pyasn1, cryptography, pycryptodome | Optional package extra; included in the production runtime bundle |
| Prometheus metrics | (none) | Built-in |
| eBPF acceleration | bcc, kernel-headers | Kernel 4.18+, optional |

## Troubleshooting

### Scapy Permission Errors

TrapNinja requires root privileges for raw socket access:

```bash
# Run with sudo
sudo python3.12 -O trapninja.py daemon foreground
```

Do not grant capture capabilities to the shared system Python binary. Use the
site-managed systemd service and least-privilege service configuration instead.

### Redis Connection Failed

```bash
# Check Redis is running
systemctl status redis

# Check Redis is listening
redis-cli ping

# Check firewall (if connecting remotely)
sudo firewall-cmd --list-ports
```

### BCC/eBPF Not Working

```bash
# Verify kernel headers match running kernel
uname -r
rpm -qa | grep kernel-devel

# Check BCC installation
python3.12 -c "from bcc import BPF; print('OK')"

# If mismatched, install matching headers
sudo dnf install kernel-devel-$(uname -r)
```

### SNMPv3 Decryption Issues

```bash
# Verify pysnmp installation
python3.12 -c "from pysnmp.entity import engine; print('OK')"

# Check cryptography
python3.12 -c "from cryptography.fernet import Fernet; print('OK')"
```

## Updating

For production, rerun the Ansible deployment workflow at the start of this
guide, selecting the required branch/tag. Do not upgrade individual production
dependencies with `pip`. For HA upgrades from 0.8.8 or earlier, provision the
shared secret and TLS configuration first and coordinate both peers; see
[HA upgrade compatibility](HA.md#upgrade-compatibility).

For development environments only:

```bash
# Update Python packages
pip3.12 install --break-system-packages --upgrade \
    scapy redis pysnmp 'pyasn1>=0.6.5' cryptography

# Restart service
sudo systemctl restart trapninja
```

## Uninstalling

```bash
# Stop service
sudo systemctl stop trapninja
sudo systemctl disable trapninja

# Remove Python packages
pip3.12 uninstall -y scapy redis pysnmp pyasn1 cryptography

# Retain configuration and logs until backups and rollback requirements
# have been reviewed. Remove only explicitly approved files.
```
