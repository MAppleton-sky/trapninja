# TrapNinja Security Documentation

This document describes the security measures implemented in TrapNinja to address common vulnerability patterns identified by static security analysis.

## Container Deployment Security

The current runtime is rootful Podman with host networking, not a rootless
application sandbox. Host interfaces, firewall policy and the host kernel are
shared. Restrict UDP trap ingress and HA TCP access to approved sources/peers.

The Quadlet uses a read-only root, `NoNewPrivileges=true` and drops capabilities
before adding `NET_RAW`, `SETUID` and `SETGID`. The default RHEL 8 eBPF profile
also grants broad `SYS_ADMIN` and unlimited memlock; this is a deliberate
privilege trade-off, not equivalent to an unprivileged container. Disable that
profile only with a tested capture fallback. Do not use `--privileged`.

Configuration, logs, metrics and captures are writable host mounts, so a
compromised process can modify them. Protect credentials/configuration and
private captures with ownership/modes; do not expose them through the metrics
directory. Keep SELinux enforcing. Relabel only application-owned mount paths,
not host library, BCC or kernel trees.

Image scans cover image-owned packages, not bind-mounted host BCC/libraries,
tcpdump or the running kernel. Patch and qualify both layers. Dependency ranges
are resolved during build; retain the image digest and dependency freeze, scan
before promotion and do not install packages into the running container.

The rootful CLI wrapper delegates commands through sudo/Podman or systemd.
Review operator authorization accordingly; do not grant unrestricted rootful
Podman access as if it were a read-only application-status permission.

See [CONTAINER.md](CONTAINER.md) for the exact mounts, capabilities and runtime
boundaries. The following sections describe application-level controls, not
a complete audit or certification of the deployed host.

## Application Security Overview

TrapNinja has been updated to address the following Common Weakness Enumerations (CWEs):

| CWE | Description | Status |
|-----|-------------|--------|
| CWE-284 | Improper Access Control (Bind Address) | Fixed |
| CWE-327 | Use of Broken or Risky Cryptographic Algorithm | SNMP standards exception; non-SNMP checksums use SHA-256 |
| CWE-23 | Relative Path Traversal | Fixed; local diagnostic path findings are false positives |
| CWE-916 | Use of Password Hash With Insufficient Computational Effort | Fixed for password derivation; checksum classifications are false positives |

## CWE-284: Improper Access Control (Bind Address)

### Background

Binding network listeners to `0.0.0.0` (all interfaces) can expose services to unintended networks, increasing attack surface.

### TrapNinja's Situation

TrapNinja has two network listeners:
1. **SNMP Trap Listener** (UDP) - Receives traps from network devices
2. **HA Cluster Listener** (TCP) - Receives heartbeats and commands from HA peer

Previously, both bound to `0.0.0.0` by default.

### Remediation Applied

1. **Configurable Bind Address**: Both listeners now support explicit bind address configuration
2. **SNMP Auto-Detection**: If not explicitly configured, the SNMP socket bind address is auto-detected from the configured interface
3. **Fallback Warning**: If SNMP auto-detection fails, `0.0.0.0` is used with a warning logged

The HA listener does not auto-detect an interface: its `listen_address` defaults
to `0.0.0.0`. Set it explicitly and restrict access with firewall rules.
Sniff/eBPF capture is selected by interface/filter rather than a UDP socket bind.

**Files Modified:**
- `config.py` - Added `BIND_ADDRESS` with auto-detection from interface
- `network.py` - Uses `BIND_ADDRESS` instead of hardcoded `0.0.0.0`
- `ha/config.py` - Added `listen_address` field to `HAConfig`
- `ha/cluster.py` - Uses `config.listen_address` for HA listener

### Configuration

**SNMP Trap Listener** (`trapninja.json`):
```json
{
  "interface": "eth0",
  "bind_address": "10.1.2.3"
}
```

If `bind_address` is not set, TrapNinja will:
1. Try to get the IP address of the configured `interface`
2. Fall back to `0.0.0.0` with a warning if detection fails

**HA Cluster Listener** (`ha_config.json`):
```json
{
  "listen_address": "10.1.2.100",
  "listen_port": 60006
}
```

### Recommendations

1. **Always set explicit bind addresses** in production environments
2. **Use management VLAN IPs** for HA communication
3. **Firewall rules** should still be applied as defense-in-depth

## CWE-327: Cryptographic Algorithm Security

### Background

Security scanners flag the use of MD5, SHA-1, and DES algorithms as these are cryptographically weak by modern standards.

### TrapNinja's Situation

TrapNinja implements **SNMPv3 protocol support**, which is governed by RFC 3414 (User-based Security Model for SNMPv3). This RFC mandates support for:

- **Authentication**: MD5 (MD5-96 HMAC) and SHA-1 (SHA-96 HMAC)
- **Privacy**: DES (DES-CBC)

These standard-defined algorithms cannot be removed without breaking protocol
compatibility with network devices. AES-128-CFB is also supported under RFC 3826.

### Remediation Applied

1. **Documentation**: Added security notes to affected files explaining RFC 3414 requirements
2. **Warnings**: Implemented runtime warnings when legacy algorithms are used
3. **Recommendations**: Log messages recommend stronger alternatives where device support exists
4. **Non-SNMP Code**: Uses HMAC-SHA-256 for HA authentication and SHA-256 for config checksums

**Files Modified:**
- `snmpv3_decryption.py` - Added CWE-327 documentation and runtime warnings
- `ha/sync/manager.py` - Config drift checksums use SHA-256
- `ha/messages.py`, `ha/cluster.py`, and `ha/transport.py` - HA messages use HMAC-SHA-256, TLS 1.3 mutual authentication, and replay checks
- `security.py` (new) - Security utilities with algorithm validation

### Example Log Output

When legacy SNMPv3 algorithms are used:
```
INFO: SNMPv3 key localization: Using MD5 (RFC 3414 required). Consider SHA-256 where device supports it. [CWE-327 acknowledged]
INFO: SNMPv3 encryption: Using DES (RFC 3414 required). Consider AES-128+ where device supports it. [CWE-327 acknowledged]
```

### Recommendations for Operators

1. **Prefer Modern Algorithms**: When configuring SNMPv3 on network devices, use:
   - Authentication: SHA-256, SHA-384, or SHA-512
   - Privacy: AES-128, AES-192, or AES-256

2. **Legacy Device Support**: MD5/DES support is maintained for compatibility with older devices that don't support modern algorithms

3. **Security Audit**: Review logs for legacy algorithm warnings and upgrade devices where possible

### HA Peer Authentication

HA communication is separate from SNMP and does not change SNMPv3 wire
behavior. When HA is enabled, both nodes require a shared secret of at least
32 UTF-8 bytes. TLS 1.3 mutual authentication is enabled by default. Explicitly
setting `tls_enabled` to `false` permits unencrypted traffic on an isolated
management network and logs a startup WARNING; this requires a deployment
security exception, not an SNMP standards exception. Native HA messages and JSON
config-sync envelopes use HMAC-SHA-256 with constant-time verification and
sequence-window replay protection. Missing or invalid authentication is
rejected before message dispatch. See [HA configuration](./HA.md#authenticated-ha-channel)
for the coordinated upgrade and certificate requirements.

## CWE-23: Path Traversal Prevention

### Background

Path traversal vulnerabilities allow attackers to access files outside the intended directory by using sequences like `../` in file paths.

### Remediation Applied

1. **Allowlist Validation**: Configuration file loading now validates against an explicit allowlist of filenames
2. **Path Canonicalization**: All paths are resolved to absolute paths before validation
3. **Directory Containment**: Paths must remain within the configuration directory
4. **Pattern Detection**: Input is checked for path traversal sequences
5. **Config Sync Allowlist**: Received HA bundles can write only named shared configuration files

**Files Modified:**
- `config.py` - `_validated_config_path()` and `ALLOWED_CONFIG_FILES` guard the shared JSON helpers
- `cli/validation.py` - Already had traversal pattern detection (confirmed adequate)
- `ha/sync/manager.py` - Rejects config bundle filenames outside the shared-config allowlist
- `security.py` (new) - `SecurePath` class for secure path operations

### Design Note: Hardcoded Paths

TrapNinja's config loading uses **hardcoded file paths** defined as constants (e.g., `DESTINATIONS_FILE`, `BLOCKED_TRAPS_FILE`). These paths are constructed from `CONFIG_DIR` + a fixed filename, so path traversal is not possible through normal operation.

`safe_load_json()`, `_load_main_config()` and `_write_config_json()` call
`_validated_config_path()` before file access. This validates canonical directory
containment and the filename allowlist. Other module-specific loaders must be
reviewed separately; the allowlist below is not a universal loader for every
JSON configuration file.

### Allowed Configuration Files

Only these filenames are permitted:
```python
ALLOWED_CONFIG_FILES = frozenset([
    'trapninja.json',
    'destinations.json',
    'blocked_traps.json',
    'listen_ports.json',
    'blocked_ips.json',
    'redirected_ips.json',
    'redirected_oids.json',
    'redirected_destinations.json',
    'cache_config.json',
    'snmpv3_credentials.json',
    'ha_config.json',
])
```

### Using SecurePath

The `security.py` module provides a `SecurePath` class for secure file operations:

```python
from trapninja.security import SecurePath, PathTraversalError

secure = SecurePath('/etc/trapninja')

# Safe file operations
try:
    path = secure.safe_join('config.json')  # Returns validated path
    with secure.safe_open('config.json', 'r') as stream:
        content = stream.read()
except PathTraversalError as e:
    logger.error(f"Path traversal attempt: {e}")
```

## CWE-916: Password Hashing Strength

### Background

Insufficient computational effort in password hashing allows brute-force attacks to succeed more quickly.

### Remediation Applied

1. **PBKDF2 Iterations**: Increased from 100,000 to 600,000 (OWASP 2023 recommendation)
2. **Algorithm**: Using PBKDF2-SHA256 (already compliant)
3. **Documentation**: Added security notes explaining iteration count choices

**Files Modified:**
- `snmpv3_credentials.py` - Increased PBKDF2 iterations to 600,000

### Implementation Details

```python
# Key derivation with OWASP 2023 recommended iterations
kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=salt,
    iterations=600000,  # OWASP 2023 recommendation
    backend=default_backend()
)
```

### Migration Note

The current credential store uses 600,000 iterations. A store encrypted by an
older implementation with different derivation parameters may not decrypt.
Back up the original encrypted file with restrictive permissions before any
migration and retain a tested rollback. `trapninja snmpv3 list-users` lists
metadata; it does **not** export passphrases or provide a recoverable credential
backup. Do not delete the credential file based on that output. Re-provision
users from the approved secret source using the interactive add-user workflow
described in [SNMPV3_CREDENTIALS.md](SNMPV3_CREDENTIALS.md).

Engine IDs are public SNMP identifiers, not secret passwords. The current store
derives its Fernet key from the engine ID, so file permissions and access control
remain essential; encryption alone does not provide an independent secret.

## Security Module Reference

The `security.py` module provides utilities for security-sensitive operations:

### Path Security

```python
from trapninja.security import SecurePath, PathTraversalError, validate_config_path

# Create secure path handler
secure = SecurePath('/etc/trapninja')

# Validate and join paths safely
safe_path = secure.safe_join('config.json')

# Check if file exists safely
exists = secure.exists('config.json')

# Open file safely
with secure.safe_open('config.json', 'r') as f:
    data = f.read()
```

### Cryptographic Validation

```python
from trapninja.security import (
    check_algorithm_security,
    validate_snmpv3_algorithm,
    log_snmpv3_security_assessment,
    secure_checksum
)

# Check algorithm security
is_ok, warning = check_algorithm_security('SHA256', 'hashing')

# Validate SNMP algorithm
is_valid, warning = validate_snmpv3_algorithm('AES128', 'priv')

# Log security assessment
log_snmpv3_security_assessment(auth_protocol='SHA256', priv_protocol='AES128')

# Calculate secure checksum (uses SHA-256)
checksum = secure_checksum(data)
```

### Key Derivation Validation

```python
from trapninja.security import validate_kdf_parameters

is_secure, warning = validate_kdf_parameters(
    iterations=600000,
    salt_length=32,
    algorithm='SHA256'
)
```

## Security Testing

After deployment, rerun the security scanner and confirm the following
dispositions. These are review recommendations, not automatically updated
scanner statuses:

| Finding | Expected Status |
|---------|-----------------|
| CWE-284 (Bind to 0.0.0.0) | Configurable; verify the deployed bind address and firewall |
| CWE-327 (MD5/SHA1/DES in SNMP) | Accepted standards-compatibility exception; warning retained |
| CWE-327 (3DES implemented with DES) | Fixed by rejecting the unsupported/misimplemented setting |
| CWE-327 (HA message MD5) | Fixed with required HMAC-SHA-256; TLS 1.3 mutual authentication is enabled by default |
| CWE-916 (HA message checksum) | CWE misclassification; actual unkeyed-authentication flaw fixed |
| CWE-916 (config drift checksums) | CWE misclassification; checksums are not password hashes, now SHA-256 |
| CWE-23 (local SNMPv3 diagnostic file input) | False positive; path is intentionally selected by a local CLI user |
| CWE-23 (Path traversal) | Fixed - Path validation added |
| CWE-916 (PBKDF2 iterations) | Fixed - Increased to 600,000 |

## Future Recommendations

1. **Argon2**: Consider migrating to Argon2id for credential encryption when library support is available on target platforms
2. **SNMPv3 Deprecation**: As devices are upgraded, phase out MD5/DES usage by tracking which devices still require legacy support
3. **Regular Audits**: Schedule periodic security scans and review the logs for legacy algorithm warnings

## References

- [RFC 3414 - User-based Security Model for SNMPv3](https://tools.ietf.org/html/rfc3414)
- [RFC 3826 - AES Privacy Protocol for SNMPv3 USM](https://www.rfc-editor.org/rfc/rfc3826)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [CWE-284: Improper Access Control](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-327: Use of a Broken or Risky Cryptographic Algorithm](https://cwe.mitre.org/data/definitions/327.html)
- [CWE-23: Relative Path Traversal](https://cwe.mitre.org/data/definitions/23.html)
- [CWE-916: Use of Password Hash With Insufficient Computational Effort](https://cwe.mitre.org/data/definitions/916.html)
