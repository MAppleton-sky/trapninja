# TrapNinja Documentation Index

**Last Updated**: 2026-12-08
**TrapNinja Version**: 0.13.4 (Beta)

Current application references live here. Root README/contributor guidance,
the historical development changelog, and the separate TrapDojo design documents
are maintained alongside them. The old `documentation/` directory was consolidated here.

Current deployment references describe the 0.13.4 OCI image, rootful Podman
and systemd Quadlet, including the external container playbook/wrapper contract.
[CONTAINER.md](CONTAINER.md) is authoritative for build, mounts, host integration,
lifecycle and acceptance checks. Legacy host-virtualenv instructions are
labelled separately. This documentation update is not runtime certification;
validate the exact image and host, and treat design targets as targets.

---

## User-Facing Documentation

### Core

| Document | Purpose | Status |
|----------|---------|--------|
| [USER_GUIDE.md](USER_GUIDE.md) | Primary user guide with modern CLI syntax | ✅ Current |
| [CLI.md](CLI.md) | Complete CLI reference for all commands | ✅ Current |
| [INSTALL.md](INSTALL.md) | Production container deployment; separate legacy/development installation | ✅ Current |
| [CONTAINER.md](CONTAINER.md) | OCI build, host integration, Quadlet lifecycle, rollback and acceptance | ✅ Current |
| [CONFIG.md](CONFIG.md) | Configuration file reference | ✅ Current |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Problem diagnosis guide | ✅ Current |

### Features

| Document | Purpose | Status |
|----------|---------|--------|
| [HA.md](HA.md) | High Availability configuration | ✅ Current |
| [CACHE.md](CACHE.md) | Redis caching and replay | ✅ Current |
| [FAILOVER_REPLAY.md](FAILOVER_REPLAY.md) | Optional cache-backed gap replay; unavailable in current image profile | ✅ Current |
| [REPLAY.md](REPLAY.md) | Capture-file replay and production safety gate | ✅ Current |
| [CONFIG_SYNC.md](CONFIG_SYNC.md) | HA configuration synchronisation | ✅ Current |
| [GRANULAR_STATS.md](GRANULAR_STATS.md) | Statistics system details | ✅ Current |
| [METRICS.md](METRICS.md) | Prometheus metrics reference | ✅ Current |
| [SNMPV3_CREDENTIALS.md](SNMPV3_CREDENTIALS.md) | SNMPv3 user management | ✅ Current |
| [SHADOW_MODE.md](SHADOW_MODE.md) | Testing and observation modes | ✅ Current |
| [FRAGMENTATION.md](FRAGMENTATION.md) | Packet fragmentation handling | ✅ Current |
| [SECURITY.md](SECURITY.md) | Security measures and CWE remediation | ✅ Current |

---

## Developer Documentation

### Proposed Features

| Document | Purpose | Status |
|----------|---------|--------|
| [TRAP_CAPTURE.md](TRAP_CAPTURE.md) | Named device-test recordings and safe lab replay | Phases 1/2/3 implemented; v3 output regeneration deferred |

### Architecture

| Document | Purpose | Status |
|----------|---------|--------|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture, design, directory structure, and deployment | ✅ Current |
| [CLI_MODULE.md](CLI_MODULE.md) | CLI module internals | ✅ Current |

*Note: DIRECTORY_STRUCTURE.md was consolidated into ARCHITECTURE.md.*

### Code Quality & Refactoring

These are dated records or proposals, not current operational instructions.
Their original commands, symbols and completion claims are preserved as
historical context. Use the current references above for supported interfaces.

| Document | Purpose | Status |
|----------|---------|--------|
| [CODE_REVIEW.md](CODE_REVIEW.md) | Security code review (Dec 2024, updated Feb 2026) | Historical |
| [refactoring/CODE-REVIEW-REFACTORING-ANALYSIS.md](refactoring/CODE-REVIEW-REFACTORING-ANALYSIS.md) | Duplication/bloat analysis & refactoring plan (Feb 2026) | Historical plan |
| [refactoring/OPTIONAL-MODULES-SYSTEM.md](refactoring/OPTIONAL-MODULES-SYSTEM.md) | Optional modules registry design | ✅ Implemented |
| [refactoring/LEGACY_CODE_REVIEW.md](refactoring/LEGACY_CODE_REVIEW.md) | Legacy code identification (Phase 1) | ✅ Complete |
| [refactoring/PHASE2_LEGACY_CODE_REVIEW.md](refactoring/PHASE2_LEGACY_CODE_REVIEW.md) | Legacy code identification (Phase 2) | ✅ Complete |
| [refactoring/REFACTORING-STATUS.md](refactoring/REFACTORING-STATUS.md) | Refactoring status at v0.8.0 | Historical snapshot |
| [refactoring/REFACTORING_PLAN.md](refactoring/REFACTORING_PLAN.md) | Original refactoring roadmap (v0.7.13) | Superseded |
| [refactoring/CLEANUP_SUMMARY.md](refactoring/CLEANUP_SUMMARY.md) | Cleanup tasks summary (v0.7.13) | ✅ Complete |
| [fixes/CACHE_INTEGRATION_FIX.md](fixes/CACHE_INTEGRATION_FIX.md) | Cache integration bug fix | ✅ Complete |
| [fixes/STATS_DUPLICATE_COUNT_FIX.md](fixes/STATS_DUPLICATE_COUNT_FIX.md) | Duplicate-count investigation and proposal | Historical proposal; not a current fix claim |

---

## Refactoring Status (Feb 2026)

Historical snapshot only; these statuses have not been re-certified as the
current backlog.

See [refactoring/CODE-REVIEW-REFACTORING-ANALYSIS.md](refactoring/CODE-REVIEW-REFACTORING-ANALYSIS.md) for full details.

| Phase | Description | Status |
|-------|-------------|--------|
| Phase 1 | Optional modules registry (`core/optional_modules.py`) | ✅ Complete |
| Phase 2 | Service refactor (`core/service_init.py`) | ✅ Complete |
| Phase 3 | CLI refactor (`cli/command_base.py`, `cli/registry.py`) | ✅ Complete |
| Phase 4 | Testing & documentation | 🔄 In Progress |

| Priority 2 | Description | Status |
|-------------|-------------|--------|
| R2.1 | Command registry system | ✅ Complete (`cli/registry.py`) |
| R2.2 | Centralised configuration I/O | Not Started |
| R2.3 | Validation consolidation | Not Started |

---

## Quick Navigation

### For Users

1. [INSTALL.md](INSTALL.md) → Installation
2. [CONTAINER.md](CONTAINER.md) → Build, deployment and acceptance
3. [USER_GUIDE.md](USER_GUIDE.md) → Daily operations
4. [CLI.md](CLI.md) → Command reference and container wrapper
5. [TROUBLESHOOTING.md](TROUBLESHOOTING.md) → Problem solving

### For Developers

1. [ARCHITECTURE.md](ARCHITECTURE.md) → System design, directory structure, deployment
2. [CLI_MODULE.md](CLI_MODULE.md) → Parser, registry and handler interfaces
3. [SECURITY.md](SECURITY.md) → Current security behavior and exceptions

---

## Directory Structure

```
docs/
├── DOCUMENTATION_INDEX.md          # This file
├── USER_GUIDE.md                   # Primary user guide
├── CLI.md                          # CLI reference
├── INSTALL.md                      # Installation guide
├── CONTAINER.md                    # OCI build, Quadlet and container operations
├── CONFIG.md                       # Configuration reference
├── TROUBLESHOOTING.md              # Problem diagnosis
├── ARCHITECTURE.md                 # Architecture, design, directory structure, deployment
├── CLI_MODULE.md                   # CLI module internals
├── HA.md                           # High Availability
├── CACHE.md                        # Trap caching
├── FAILOVER_REPLAY.md              # Automatic replay
├── REPLAY.md                       # Capture-file replay
├── CONFIG_SYNC.md                  # HA config sync
├── GRANULAR_STATS.md               # Statistics system
├── METRICS.md                      # Prometheus metrics
├── SNMPV3_CREDENTIALS.md           # SNMPv3 management
├── SHADOW_MODE.md                  # Testing modes
├── FRAGMENTATION.md                # Packet fragmentation
├── SECURITY.md                     # Security measures
├── CODE_REVIEW.md                  # Security code review
├── refactoring/                    # Refactoring documentation
│   ├── CODE-REVIEW-REFACTORING-ANALYSIS.md  # Historical refactoring plan
│   ├── REFACTORING-STATUS.md                # Historical status snapshot
│   ├── OPTIONAL-MODULES-SYSTEM.md           # Optional modules design
│   ├── LEGACY_CODE_REVIEW.md                # Legacy code Phase 1
│   ├── PHASE2_LEGACY_CODE_REVIEW.md         # Legacy code Phase 2
│   ├── REFACTORING_PLAN.md                  # Original roadmap (superseded)
│   └── CLEANUP_SUMMARY.md                   # Cleanup tasks (v0.7.13)
└── fixes/
    ├── CACHE_INTEGRATION_FIX.md             # Historical cache fix details
    └── STATS_DUPLICATE_COUNT_FIX.md          # Historical investigation/proposal
```

---

*Documentation Index Version: 2.0.0*
