# TrapNinja Architecture

**Version:** 0.13.3
**Last Updated:** November 2026

**Feature in progress:** [Named trap capture sessions](TRAP_CAPTURE.md) describes
independent production/lab recording (Phase 1), inspection/archive/retention
(Phase 2) and the proposed later lab replay workflow.

---

## Table of Contents

- [Overview](#overview)
- [Problem Statement & Business Context](#problem-statement--business-context)
- [C4 System Context Diagram](#c4-system-context-diagram)
- [C4 Container Diagram](#c4-container-diagram)
- [Request Flow Sequence](#request-flow-sequence)
- [Technology Stack](#technology-stack)
- [Data Flow](#data-flow)
- [HA Architecture](#ha-architecture)
- [Config Synchronisation](#config-synchronisation)
- [Capture Mode Selection](#capture-mode-selection)
- [Data Model](#data-model)
- [Directory Structure](#directory-structure)
- [Module Responsibilities](#module-responsibilities)
- [Deployment Model](#deployment-model)
- [Key Design Decisions](#key-design-decisions)
- [Performance Targets](#performance-targets)
- [Deployment Architecture](#deployment-architecture)
- [System Requirements](#system-requirements)
- [API / CLI Reference Summary](#api--cli-reference-summary)
- [Constants Reference](#constants-reference)
- [Related Documentation](#related-documentation)

---

## Overview

TrapNinja is an SNMP trap forwarding system designed for telecommunications environments with a 99.999% availability objective. That figure is a target, not a measured or guaranteed service level. The system captures SNMP traps from multi-vendor network equipment and routes them to Network Operations Centers (NOCs) based on configured rules.

**Primary Users:** Network Operations Teams (Voice NOC, Broadband NOC, Transmission NOC, Core Network Team)

**Key Capabilities:**
- High-throughput packet processing (throughput and burst figures are targets; see [Performance Targets](#performance-targets))
- Primary/Secondary high-availability with a sub-3-second failover target
- Service-based routing to specialized NOCs by IP or OID patterns
- Best-effort recovery of eligible cached traps during monitoring outages; cache and replay do not guarantee zero loss
- SNMPv3 decryption and conversion to SNMPv2c
- Prometheus-compatible metrics for comprehensive monitoring

---

## Problem Statement & Business Context

### Problem Statement

Telecommunications networks generate thousands of SNMP traps per second from diverse equipment including Cisco ASR/NCS routers and Nokia 7750SR/7950XRS systems. Traditional trap forwarding solutions lack the performance, resilience, and intelligent routing capabilities needed for modern carrier-grade operations. Specifically:

1. **Performance bottlenecks** during network events like fiber cuts cause trap floods of 10,000-100,000+ traps that overwhelm traditional forwarders
2. **Single points of failure** in trap forwarding paths result in missed alarms during critical network events
3. **Lack of intelligent routing** forces all NOC teams to receive all traps, creating alert fatigue
4. **Monitoring outages** cause permanent trap loss with no ability to backfill historical data
5. **SNMPv3 encrypted traps** cannot be processed by legacy monitoring systems

### Business Context

- **Primary Users:** Voice NOC, Broadband NOC, Transmission Team, Core Network Operations
- **Use Cases:**
  - Real-time forwarding of SNMP traps to multiple monitoring destinations
  - Service-based routing of traps to specialized NOC teams
  - Blocking noisy or irrelevant trap sources at the forwarder level
  - Replaying cached traps during monitoring system outages
  - Decrypting SNMPv3 traps for legacy monitoring system compatibility
- **Non-Functional Targets (not verified service guarantees):**
  - **Availability:** 99.999% objective with automatic failover
  - **Performance:** 10,000+ traps/second sustained and 100,000+ burst handling are target figures
  - **Latency:** Sub-millisecond forwarding latency is a target
  - **Scalability:** Horizontal scaling via additional HA pairs is a deployment goal
  - **Security:** SNMPv3 decryption and encrypted credential storage; cache retention is configurable
- **Integration Points:** Network Elements (Cisco, Nokia, etc.), NOC Monitoring Systems, Prometheus/Grafana, Redis Cache

---

## C4 System Context Diagram

```mermaid
graph TD
    subgraph Users ["👥 Operations Teams"]
        VoiceNOC["🎧 Voice NOC<br/>Voice Network Team"]
        BroadbandNOC["🌐 Broadband NOC<br/>Internet Services Team"]
        TransNOC["📡 Transmission NOC<br/>Fiber/Transport Team"]
        CoreNOC["🔧 Core NOC<br/>Core Network Team"]
    end

    subgraph NetworkElements ["🖧 Network Elements"]
        CiscoASR["📦 Cisco ASR/NCS<br/>Aggregation Routers"]
        Nokia["📦 Nokia 7750SR/7950XRS<br/>Core Routers"]
        OtherNE["📦 Other SNMP Devices<br/>Switches, Firewalls, etc."]
    end

    subgraph TrapNinjaSystem ["🥷 TrapNinja HA Cluster"]
        Primary["🟢 Primary Node<br/>Active Forwarding"]
        Secondary["🟡 Secondary Node<br/>Standby + Cache"]
    end

    subgraph ExternalSystems ["⚙️ External Systems"]
        Redis[("💾 Redis Cache<br/>Trap Buffering")]
        Prometheus["📊 Prometheus<br/>Metrics Collection"]
        Grafana["📈 Grafana<br/>Dashboards"]
    end

    CiscoASR -->|"UDP 162<br/>SNMP Traps"| Primary
    Nokia -->|"UDP 162<br/>SNMP Traps"| Primary
    OtherNE -->|"UDP 162<br/>SNMP Traps"| Primary

    CiscoASR -.->|"UDP 162<br/>SNMP Traps"| Secondary
    Nokia -.->|"UDP 162<br/>SNMP Traps"| Secondary
    OtherNE -.->|"UDP 162<br/>SNMP Traps"| Secondary

    Primary <-->|"TCP 60006<br/>TLS 1.3 by default; authenticated HA/config-sync messages"| Secondary
    Primary -->|"Redis Streams<br/>Trap Caching"| Redis
    Secondary -->|"Redis Streams<br/>Trap Caching"| Redis

    Primary -->|"UDP 162<br/>Forwarded Traps"| VoiceNOC
    Primary -->|"UDP 162<br/>Forwarded Traps"| BroadbandNOC
    Primary -->|"UDP 162<br/>Forwarded Traps"| TransNOC
    Primary -->|"UDP 162<br/>Forwarded Traps"| CoreNOC

    Primary -->|".prom textfile<br/>node_exporter"| Prometheus
    Secondary -->|".prom textfile<br/>node_exporter"| Prometheus
    Prometheus -->|"PromQL Queries"| Grafana

    classDef user fill:#fff3e0,stroke:#ef6c00,stroke-width:2px
    classDef network fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    classDef trapninja fill:#e8f5e9,stroke:#2e7d32,stroke-width:3px
    classDef external fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px

    class VoiceNOC,BroadbandNOC,TransNOC,CoreNOC user
    class CiscoASR,Nokia,OtherNE network
    class Primary,Secondary trapninja
    class Redis,Prometheus,Grafana external
```

---

## C4 Container Diagram

```mermaid
graph TD
    subgraph TrapNinjaNode ["🥷 TrapNinja Node - Python 3.12"]

        subgraph CaptureLayer ["Capture Layer"]
            eBPF["⚡ eBPF Capture<br/>ebpf.py<br/>Kernel-space filtering"]
            SocketCapture["🔌 Socket Capture<br/>network.py<br/>UDP listeners"]
            SniffCapture["📡 Scapy Sniff<br/>core/capture.py<br/>libpcap"]
        end

        subgraph ProcessingLayer ["Processing Layer"]
            PacketQueue[("📥 Packet Queue<br/>200K capacity<br/>queue.Queue")]
            Workers["⚙️ Packet Workers<br/>processing/worker.py<br/>up to 2x CPU, max 32"]
            Parser["🔍 SNMP Parser<br/>processing/parser.py<br/>Fast-path + slow-path"]
            Forwarder["📤 Forwarder<br/>processing/forwarder.py<br/>Socket pooling"]
        end

        subgraph FilteringLayer ["Filtering & Routing"]
            IPFilter["🚫 IP Filter<br/>processing/packet_handler.py<br/>blocked_ips.json"]
            OIDFilter["🚫 OID Filter<br/>processing/packet_handler.py<br/>blocked_traps.json"]
            Redirection["🔀 Redirection<br/>redirection.py<br/>IP/OID routing"]
        end

        subgraph HALayer ["High Availability"]
            HACluster["🔄 HA Cluster<br/>cluster.py<br/>State management"]
            ConfigSync["📋 Config Sync<br/>sync/manager.py<br/>Shared configs"]
            StateManager["📊 State Manager<br/>state.py<br/>PRIMARY/SECONDARY"]
        end

        subgraph CacheLayer ["Cache Layer"]
            TrapCache["💾 Trap Cache<br/>redis_backend.py<br/>Rolling retention"]
            ReplayEngine["⏪ Replay Engine<br/>replay.py<br/>Rate-limited replay"]
            FailoverReplay["🔄 CLI Gap Tracker<br/>cache/failover/manager.py<br/>Separate from HA replay"]
        end

        subgraph StatsLayer ["Statistics & Metrics"]
            GranularStats["📊 Granular Stats<br/>stats/collector.py<br/>Per-IP/OID tracking"]
            PrometheusMetrics["📈 Prometheus<br/>metrics/exporter.py<br/>Counter/Gauge export"]
        end

        subgraph CLILayer ["CLI & Control"]
            CLIParser["⌨️ CLI Parser<br/>cli/parsers/<br/>Argument handling"]
            ControlSocket["🔌 Control Socket<br/>control.py<br/>Unix socket IPC"]
        end

        subgraph SNMPv3Layer ["SNMPv3 Processing"]
            Decryptor["🔐 SNMPv3 Decryptor<br/>snmpv3_decryption.py<br/>AES/DES decryption"]
            CredStore["🔑 Credential Store<br/>snmpv3_credentials.py<br/>Engine ID mapping"]
        end
    end

    subgraph ExternalDeps ["External Dependencies"]
        Redis[("💾 Redis 5.0.3<br/>Streams API")]
        Destinations["📡 NOC Destinations<br/>UDP 162"]
        PeerNode["🔄 HA Peer Node<br/>TCP 60006<br/>TLS 1.3 by default"]
    end

    eBPF --> PacketQueue
    SocketCapture --> PacketQueue
    SniffCapture --> PacketQueue

    PacketQueue --> Workers
    Workers --> Parser
    Parser --> IPFilter
    IPFilter --> OIDFilter
    OIDFilter --> Redirection
    Redirection --> Forwarder

    Workers --> HACluster
    HACluster --> StateManager
    HACluster <--> ConfigSync

    Workers --> TrapCache
    TrapCache --> Redis
    FailoverReplay --> TrapCache
    ReplayEngine --> Forwarder

    Workers --> GranularStats
    GranularStats --> PrometheusMetrics

    Forwarder --> Destinations
    HACluster <--> PeerNode
    ConfigSync <--> PeerNode

    classDef capture fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    classDef processing fill:#fff3e0,stroke:#ef6c00,stroke-width:2px
    classDef filtering fill:#ffebee,stroke:#c62828,stroke-width:2px
    classDef ha fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    classDef cache fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px
    classDef stats fill:#e0f2f1,stroke:#00695c,stroke-width:2px
    classDef external fill:#fce4ec,stroke:#880e4f,stroke-width:2px

    class eBPF,SocketCapture,SniffCapture capture
    class PacketQueue,Workers,Parser,Forwarder processing
    class IPFilter,OIDFilter,Redirection filtering
    class HACluster,ConfigSync,StateManager ha
    class TrapCache,ReplayEngine,FailoverReplay cache
    class GranularStats,PrometheusMetrics stats
    class Redis,Destinations,PeerNode external
```

### Container Diagram Explanation

TrapNinja is implemented as a Python 3.12 application with modular architecture for maintainability and performance. The system is organized into distinct layers:

**Capture Layer:** eBPF is attempted when available and not explicitly bypassed; otherwise the configured socket or sniff capture path is used. Throughput figures sometimes associated with these modes are targets, not verified guarantees. Only one capture method is intended to run at a time.

**Processing Layer:** A thread-safe queue defaults to 200,000 packets. The service starts up to 32 workers (twice the CPU count, capped at 32). The SNMP parser implements a fast path for SNMPv2c and a full parsing path for other packets. The forwarder uses a socket pool when raw sockets are available.

**Filtering & Routing Layer:** Configuration-driven filtering blocks unwanted IPs and OIDs. The redirection engine routes traps to specialized destinations based on source IP or trap OID patterns, enabling service-based routing to different NOC teams.

**High Availability Layer:** The HA Cluster manages PRIMARY/SECONDARY state with automatic failover. The state machine aims to keep exactly one node forwarding, but this is not an availability guarantee. Peer traffic uses TLS 1.3 by default; disabling TLS with `tls_enabled: false` leaves mandatory shared-secret HMAC authentication and replay protection enabled but makes the connection unencrypted. The shared secret must be at least 32 bytes. Config Sync synchronizes selected shared configuration files.

**Cache Layer:** Redis Streams-based trap caching with configurable retention (default 2 hours) provides a best-effort replay source. Cache writes run synchronously in packet-processing workers after forwarding, or on secondary nodes that do not forward. HA failover replay is conditional on cache availability and cached entries; it does not guarantee that every missed trap can be recovered. The separate CLI failover tracker is not a live forwarding record.

**Statistics & Metrics Layer:** Node-local granular statistics track per-IP, per-OID, and per-destination metrics. Prometheus-format metrics are exported for monitoring integration; statistics are not synchronized between HA peers.

**SNMPv3 Layer:** The decryption engine handles supported encrypted SNMPv3 traps, and the credential store manages engine-ID/user mappings. Decryption/conversion depends on valid credentials and configured protocols.

---

## Request Flow Sequence

```mermaid
sequenceDiagram
    autonumber
    participant NE as Network Element
    participant Capture as Capture Layer
    participant Queue as Packet Queue
    participant Worker as Packet Worker
    participant HA as HA Cluster
    participant Filter as IP/OID Filter
    participant Parser as SNMP Parser
    participant Cache as Redis Cache
    participant Fwd as Forwarder
    participant NOC as NOC Destination

    NE->>+Capture: UDP 162 SNMP Trap
    Capture->>Queue: Enqueue PacketData
    Note over Queue: 200K capacity<br/>Thread-safe

    Queue->>+Worker: Dequeue batch
    Worker->>HA: is_forwarding_enabled?

    alt SECONDARY Mode
        HA-->>Worker: False
        Worker->>Cache: Store trap synchronously (if enabled)
        Worker-->>Worker: Increment ha_blocked
        Note over Worker: Do not forward
    else PRIMARY Mode
        HA-->>Worker: True
        Worker->>Filter: Check blocked_ips
        alt IP Blocked
            Filter-->>Worker: BLOCKED
            Worker-->>Worker: Increment blocked
        else IP Allowed
            Filter-->>Worker: ALLOWED
            Worker->>Parser: Parse SNMP payload
            Parser-->>Worker: trap_oid, varbinds
            Worker->>Filter: Check blocked_traps
            alt OID Blocked
                Filter-->>Worker: BLOCKED
            else OID Allowed
                Worker->>Fwd: forward_packet
                Fwd->>NOC: UDP 162 Forwarded Trap
                NOC-->>Fwd: ACK implicit
                Fwd-->>Worker: ForwardingResult
                Worker-->>Worker: Increment forwarded
                Worker->>Cache: Store trap synchronously (if enabled)
                Cache-->>Redis: XADD stream
            end
        end
    end

    deactivate Worker
    deactivate Capture
```

---

## Technology Stack

**Runtime & Languages:**
- Python 3.12+ (production uses `-O`)
- Scapy 2.5+ (packet capture and parsing)
- BCC/eBPF (kernel-space packet acceleration; availability depends on OS/kernel packaging)

**Data Storage:**
- Redis 5.0.3 (Streams API for trap caching; retention trimming must remain Redis 5 compatible)
- JSON files (configuration persistence)

**Infrastructure:**
- RHEL 8/9 (production target)
- systemd (service management)
- Ansible (deployment automation, playbooks maintained in a separate repository)

**Networking:**
- Raw sockets (high-performance forwarding)
- UDP port 162 (SNMP trap reception)
- TCP port 60006 (HA heartbeat and config synchronisation; TLS 1.3 enabled by default)

**Monitoring & Security:**
- Prometheus (metrics export)
- HMAC-SHA256 (mandatory HA message authentication and replay checks; TLS 1.3 enabled by default)
- SNMPv3 decryption (pysnmp and PyCryptodome)

---

## Data Flow

```
┌───────────────────────────────────────────────────────────────────────────┐
│                              CAPTURE LAYER                                 │
│   ┌─────────┐    ┌─────────┐    ┌─────────┐                               │
│   │ eBPF    │    │ Socket  │    │ Scapy   │                               │
│   │ Capture │    │ Capture │    │ Sniff   │                               │
│   └────┬────┘    └────┬────┘    └────┬────┘                               │
│        └──────────────┼──────────────┘                                    │
│               (Only ONE method active)                                     │
└───────────────────────┼───────────────────────────────────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         PACKET QUEUE (200K capacity)                       │
└───────────────────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                      PROCESSING WORKERS (2x CPU cores)                     │
│                                                                            │
│   ┌─────────────────────────────────────────────────────────────────┐     │
│   │  1. HA Check (is_forwarding_enabled)                            │     │
│   │     └─► If SECONDARY: cache trap, increment ha_blocked, SKIP    │     │
│   │                                                                  │     │
│   │  2. IP Block Check                                               │     │
│   │     └─► If blocked_ip: DROP or redirect to blocked_dest         │     │
│   │                                                                  │     │
│   │  3. SNMP Parse (fast path first, slow path fallback)            │     │
│   │                                                                  │     │
│   │  4. OID Block/Redirect Check                                     │     │
│   │     └─► Apply redirection rules if matched                       │     │
│   │                                                                  │     │
│   │  5. Determine Destinations                                       │     │
│   │                                                                  │     │
│   │  6. Record outcome statistics; cache synchronously after forward │     │
│   └─────────────────────────────────────────────────────────────────┘     │
└───────────────────────────────────────────────────────────────────────────┘
                        │
          ┌─────────────┼─────────────┐
          ▼             ▼             ▼
┌──────────────┐ ┌──────────────┐ ┌──────────────┐
│ Redis Cache  │ │  Forwarding  │ │  Statistics  │
│ (if enabled) │ │    Layer     │ │   Export     │
└──────────────┘ └──────┬───────┘ └──────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                          FORWARDING LAYER                                  │
│                                                                            │
│   forward_packet() - Shared forwarding function                             │
│   Source Port: FORWARD_SOURCE_PORT (10162); capture is inbound-only          │
│                                                                            │
│   ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                    │
│   │ Destination 1│  │ Destination 2│  │ Destination N│                    │
│   │  Raw Socket  │  │  Raw Socket  │  │  Raw Socket  │                    │
│   └──────────────┘  └──────────────┘  └──────────────┘                    │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## HA Architecture

```
   Primary Node                    Secondary Node
   ┌─────────────────┐            ┌─────────────────┐
   │    TrapNinja    │◄──────────►│    TrapNinja    │
   │    (ACTIVE)     │  Heartbeat │    (STANDBY)    │
   │                 │ (TCP/TLS)  │                 │
   │  is_forwarding  │            │  is_forwarding  │
   │     = True      │            │     = False     │
   │                 │            │                 │
   │  Config Sync ──────────────────► Pull configs  │
   │  (push changes) │            │  on startup     │
   └────────┬────────┘            └────────┬────────┘
            │                              │
            ▼                              ▼
      Forwards Traps               Caches Traps
     to Destinations              (for failover replay)
```

### HA States

| State | `is_forwarding_enabled()` | Behavior |
|-------|--------------------------|----------|
| PRIMARY | True | Forwards all traps, pushes config changes |
| SECONDARY | False | Caches traps, pulls configs, monitors primary |
| STANDALONE | True | No HA, forwards all traps |
| INITIALIZING | False | Starting up, no forwarding |
| FAILOVER | False | Transitioning before becoming PRIMARY |
| SPLIT_BRAIN | False | Both nodes detected as primary |
| ERROR | False | Error state, no forwarding |

---

## Config Synchronisation

**Shared configs** (synced between nodes by HA Config Sync):
- `destinations.json`
- `blocked_ips.json`
- `blocked_traps.json`
- `redirected_*.json`

**Node-local configs** (not synced):
- `ha_config.json`
- `cache_config.json`
- `listen_ports.json`
- `capture_config.json`
- `shadow_config.json`

Statistics are node-local. The daemon constructs the granular statistics collector with built-in defaults and takes its global labels from `metrics_config.json`; it does not load `stats_config.json`. `sync_config.json` is also not loaded by daemon startup. Do not rely on either file to change runtime behavior.

---

## Capture Mode Selection

The service first attempts eBPF capture unless parallel/shadow/mirror mode
forces sniffing. If eBPF is unavailable or fails, standard capture uses the
configured socket or sniff mode (`auto` currently selects sniff). Performance
depends on the environment and is not guaranteed.

### Critical: Single Capture Method

Only ONE capture method runs at a time. Running multiple methods simultaneously causes packet duplication.

The capture implementation is in `core/service_init.py` and
`core/capture.py`; `CAPTURE_MODE` accepts `auto`, `socket`, or `sniff`.

---

## Data Model

The diagram is a conceptual view of runtime data relationships, not a
relational database schema.

```mermaid
erDiagram
    PACKET_DATA {
        string src_ip PK
        int dst_port
        bytes payload
        float timestamp
    }

    PARSED_TRAP {
        string version
        string source_ip FK
        string trap_oid
        string enterprise_oid
        json varbinds
        string community
        string security_name
    }

    DESTINATION {
        string ip PK
        int port PK
        string tag
        boolean enabled
    }

    BLOCKED_IP {
        string ip PK
        datetime added_at
    }

    BLOCKED_OID {
        string oid PK
        datetime added_at
    }

    REDIRECTION_RULE {
        string pattern PK
        string rule_type
        string tag FK
        boolean enabled
    }

    CACHE_ENTRY {
        string entry_id PK
        string destination FK
        datetime timestamp
        string source_ip
        string trap_oid
        string pdu_base64
    }

    HA_STATE {
        string instance_id PK
        string state
        boolean is_forwarding
        float uptime
        int priority
        string peer_host
        float peer_last_seen
    }

    IP_STATS {
        string ip PK
        int trap_count
        float rate_per_second
        datetime first_seen
        datetime last_seen
        json top_oids
    }

    OID_STATS {
        string oid PK
        int trap_count
        float rate_per_second
        int unique_sources
        datetime first_seen
        datetime last_seen
    }

    SNMPV3_CREDENTIAL {
        string engine_id PK
        string username PK
        string encrypted_credentials
    }

    PACKET_DATA ||--o{ PARSED_TRAP : parses_to
    PARSED_TRAP }o--|| DESTINATION : forwards_to
    DESTINATION ||--o{ CACHE_ENTRY : stores
    PARSED_TRAP }o--o| BLOCKED_IP : filtered_by
    PARSED_TRAP }o--o| BLOCKED_OID : filtered_by
    REDIRECTION_RULE }o--|| DESTINATION : routes_to
    PARSED_TRAP }o--o{ REDIRECTION_RULE : matched_by
    PACKET_DATA ||--|| IP_STATS : updates
    PARSED_TRAP ||--|| OID_STATS : updates
    PARSED_TRAP }o--o| SNMPV3_CREDENTIAL : decrypted_by
```

**Data Flow Explanation:**

1. **PACKET_DATA** represents raw captured packets queued for processing
2. **PARSED_TRAP** contains extracted SNMP information after parsing
3. **DESTINATION** defines forwarding targets, loaded from `destinations.json`
4. **BLOCKED_IP/BLOCKED_OID** filter unwanted traffic at processing time
5. **REDIRECTION_RULE** maps IP/OID patterns to destination tags for service-based routing
6. **CACHE_ENTRY** stores traps in Redis Streams for replay capability
7. **HA_STATE** tracks cluster state for coordinated failover
8. **IP_STATS/OID_STATS** collect granular metrics for monitoring dashboards
9. **SNMPV3_CREDENTIAL** stores an encrypted credential record keyed by engine ID and user

---

## Directory Structure

### Repository Layout

```
trapninja/
├── src/                              # DEPLOYABLE CODE
│   ├── trapninja.py                  # Application entry point
│   ├── VERSION                       # Version file (read by code)
│   ├── trapninja/                    # Python package (18 top-level modules)
│   │   ├── __init__.py               # Package exports
│   │   ├── __version__.py            # Reads VERSION file
│   │   ├── main.py                   # CLI entry point
│   │   ├── service.py                # Main service orchestration
│   │   ├── config.py                 # Configuration loading
│   │   ├── daemon.py                 # Daemon management
│   │   ├── network.py                # Network/UDP listener and queue integration
│   │   ├── ebpf.py                   # eBPF acceleration module
│   │   ├── replay_engine.py          # Legacy replay orchestration
│   │   ├── shadow.py                 # Shadow/mirror mode logic
│   │   ├── control.py                # Unix socket control interface
│   │   ├── control_handlers.py       # Extracted control socket handlers
│   │   ├── security.py               # Security utilities
│   │   ├── logger.py                 # Logging configuration
│   │   ├── redirection.py            # IP/OID redirection
│   │   ├── diagnostics.py            # System diagnostics
│   │   ├── snmpv3_decryption.py      # SNMPv3 decryption engine
│   │   ├── snmpv3_credentials.py     # SNMPv3 credential management
│   │   ├── snmpv3_generator.py       # SNMPv3 test packet generation
│   │   │
│   │   ├── cache/                    # Redis caching and replay
│   │   │   ├── __init__.py
│   │   │   ├── redis_backend.py      # TrapCache, RetentionManager
│   │   │   ├── replay.py             # ReplayEngine
│   │   │   └── failover/             # Failover replay
│   │   │       ├── __init__.py
│   │   │       ├── detector.py       # GapDetector
│   │   │       ├── manager.py        # FailoverReplayManager
│   │   │       └── tracker.py        # FailoverTracker
│   │   │
│   │   ├── cli/                      # CLI command modules and parsers/
│   │   │   ├── __init__.py
│   │   │   ├── command_base.py       # Generic config managers
│   │   │   ├── registry.py           # Declarative command registry
│   │   │   ├── config_commands.py    # Config subcommand
│   │   │   ├── parser.py             # Compatibility shim → re-exports from cli/parsers/
│   │   │   ├── validation.py         # Input validation
│   │   │   ├── executor.py           # Command dispatch
│   │   │   ├── output.py             # Output formatting
│   │   │   ├── daemon_commands.py    # Service lifecycle
│   │   │   ├── filtering_commands.py # IP/OID block/unblock
│   │   │   ├── ha_commands.py        # HA status/promote/demote
│   │   │   ├── cache_commands.py     # Cache query/replay/clear
│   │   │   ├── stats_commands.py     # Statistics display
│   │   │   ├── shadow_commands.py    # Shadow mode
│   │   │   ├── snmpv3_commands.py    # SNMPv3 credentials
│   │   │   ├── sync_commands.py      # Config sync
│   │   │   ├── failover_commands.py  # Failover replay
│   │   │   ├── metrics_commands.py   # Metrics display
│   │   │   └── parsers/              # Modular argument parser definitions
│   │   │       ├── __init__.py       # create_argument_parser() assembly
│   │   │       ├── base.py           # Formatters, type validators, TrapNinjaArgumentParser
│   │   │       ├── daemon.py         # daemon subcommands
│   │   │       ├── config.py         # config subcommands
│   │   │       ├── filtering.py      # filter subcommands
│   │   │       ├── ha.py             # ha subcommands
│   │   │       ├── snmpv3.py         # snmpv3 subcommands
│   │   │       ├── cache.py          # cache subcommands
│   │   │       ├── stats.py          # stats subcommands
│   │   │       ├── metrics.py        # metrics subcommands
│   │   │       ├── shadow.py         # shadow subcommands
│   │   │       ├── failover.py       # failover subcommands
│   │   │       ├── sync.py           # sync subcommands
│   │   │       ├── replay.py         # replay subcommands
│   │   │       └── legacy.py         # hidden backward-compatible flat flags
│   │   │
│   │   ├── core/                     # Types, constants, exceptions
│   │   │   ├── __init__.py
│   │   │   ├── constants.py          # FORWARD_SOURCE_PORT, etc.
│   │   │   ├── exceptions.py         # TrapNinjaError, etc.
│   │   │   ├── types.py              # PacketData, Destination, etc.
│   │   │   ├── optional_modules.py   # Lazy-loading module registry
│   │   │   ├── service_init.py       # 15-phase service initializer
│   │   │   ├── capture.py            # Capture mode handling
│   │   │   └── fragmentation.py      # Packet fragmentation
│   │   │
│   │   ├── ha/                       # High Availability
│   │   │   ├── __init__.py
│   │   │   ├── api.py                # Public HA API
│   │   │   ├── cluster.py            # HACluster implementation
│   │   │   ├── config.py             # HAConfig dataclass
│   │   │   ├── messages.py           # HAMessage types
│   │   │   ├── state.py              # HAState enum
│   │   │   ├── transport.py          # TLS peer transport
│   │   │   └── sync/                 # Config synchronisation
│   │   │       ├── __init__.py
│   │   │       ├── config_bundle.py  # SharedConfig types
│   │   │       └── manager.py        # ConfigSyncManager
│   │   │
│   │   ├── metrics/                  # Prometheus metrics
│   │   │   ├── __init__.py
│   │   │   ├── collector.py          # Metrics collection
│   │   │   ├── config.py             # Metrics configuration
│   │   │   └── exporter.py           # Prometheus textfile/JSON export
│   │   │
│   │   ├── processing/               # Packet processing and instrumentation
│   │   │   ├── __init__.py
│   │   │   ├── parser.py             # Fast SNMP parsing
│   │   │   ├── forwarder.py          # Packet forwarding + SocketPool
│   │   │   ├── worker.py             # Processing workers
│   │   │   ├── stats.py              # Processing statistics
│   │   │   ├── pipeline_timing.py    # Optional latency instrumentation
│   │   │   ├── config_cache.py       # Configuration caching
│   │   │   └── packet_handler.py     # Refactored packet handling
│   │   │
│   │   ├── snmpv3/                   # SNMPv3 protocol utilities
│   │   │   ├── __init__.py
│   │   │   └── ber.py                # BER parsing
│   │   │
│   │   └── stats/                    # Node-local statistics collection
│   │       ├── __init__.py
│   │       ├── collector.py          # GranularStatsCollector
│   │       ├── models.py             # IPStats, OIDStats, etc.
│   │       └── api.py                # Statistics query API
│   │
├── dev/                              # DEVELOPMENT FILES (not deployed)
│   ├── CHANGELOG.md
│   ├── requirements.txt
│   ├── requirements-minimal.txt
│   ├── scripts/                      # Build/install scripts
│   ├── tests/                        # Test suite
│   └── tools/                        # Development tools
│
├── docs/                             # DOCUMENTATION (not deployed)
│
├── config.example/                   # EXAMPLE CONFIGURATIONS
│
├── pyproject.toml                    # Python packaging (pip install)
├── pytest.ini                        # Test configuration
├── MANIFEST.in                       # Package manifest
├── README.md
├── LICENSE
└── .gitignore
```

### Package Summary

| Package | Purpose |
|---------|---------|
| `cache/` | Redis-based trap caching and replay |
| `cli/` | Command-line interface modules and modular argument parsers |
| `core/` | Shared constants, types, exceptions, optional module registry |
| `ha/` | High availability with config sync |
| `metrics/` | Prometheus-compatible metrics collection and export |
| `processing/` | Packet processing pipeline and instrumentation |
| `snmpv3/` | SNMPv3 protocol utilities |
| `stats/` | Node-local granular per-IP/OID statistics |

---

## Module Responsibilities

### Top-Level Modules

| Module | Responsibility |
|--------|---------------|
| `config.py` | Load/save configuration, define paths and constants |
| `daemon.py` | Process daemonization, PID management, subprocess spawning |
| `service.py` | Main service loop, component initialization, capture mode selection |
| `network.py` | UDP listeners and packet-queue integration |
| `ebpf.py` | eBPF kernel-space packet acceleration |
| `shadow.py` | Shadow/mirror mode for parallel testing without forwarding |
| `redirection.py` | IP and OID-based trap routing to alternate destinations |
| `control.py` | Unix socket server for CLI communication |
| `control_handlers.py` | Extracted handler functions for control socket commands |
| `security.py` | Security utilities and input sanitisation |
| `diagnostics.py` | System health checks and diagnostic commands |
| `logger.py` | Logging configuration |
| `snmpv3_credentials.py` | SNMPv3 credential store (engine ID mapping) |
| `snmpv3_decryption.py` | SNMPv3 AES/DES decryption engine |

### Sub-Packages

#### `cache/` - Trap Caching System

Redis-based trap storage with rolling retention for replay during monitoring outages.

| Module | Purpose |
|--------|---------|
| `redis_backend.py` | TrapCache class, Redis Streams operations, RetentionManager |
| `replay.py` | ReplayEngine with rate limiting and filtering |
| `failover/detector.py` | GapDetector for identifying outage windows |
| `failover/manager.py` | CLI failover tracking and manual gap replay |
| `failover/tracker.py` | FailoverTracker for state persistence |

**Key Classes:**
- `TrapCache` - Store and retrieve traps by destination
- `ReplayEngine` - Time-windowed replay with rate control
- `FailoverReplayManager` - CLI tracking and replay functions (separate from HA-promotion replay)

#### `cli/` - Command Line Interface

Modular CLI with security-focused input validation and declarative command registry.

| Module | Purpose |
|--------|---------|
| `command_base.py` | Generic ConfigListManager, ConfigPairListManager, ConfigGroupManager |
| `registry.py` | Declarative CommandDef registry replacing if/elif dispatch |
| `config_commands.py` | `trapninja config` subcommand handlers |
| `parser.py` | Compatibility shim; re-exports from `cli/parsers/` |
| `validation.py` | InputValidator with security patterns, sanitization |
| `executor.py` | Command dispatch based on parsed arguments |
| `output.py` | Formatted output helpers, table generation |
| `daemon_commands.py` | `trapninja daemon` subcommand handlers |
| `filtering_commands.py` | `trapninja filter` subcommand handlers |
| `ha_commands.py` | `trapninja ha` subcommand handlers |
| `cache_commands.py` | `trapninja cache` subcommand handlers |
| `stats_commands.py` | `trapninja stats` subcommand handlers |
| `shadow_commands.py` | `trapninja shadow` subcommand handlers |
| `snmpv3_commands.py` | `trapninja snmpv3` subcommand handlers |
| `sync_commands.py` | `trapninja sync` subcommand handlers |
| `failover_commands.py` | `trapninja failover` subcommand handlers |
| `metrics_commands.py` | `trapninja metrics` subcommand handlers |

**`cli/parsers/` — Argument Parser Definitions**

| Module | Purpose |
|--------|---------|
| `__init__.py` | `create_argument_parser()` — assembles all category parsers |
| `base.py` | `TrapNinjaArgumentParser`, formatters, `validated_ip/oid/tag/port` validators |
| `daemon.py` | `daemon` category argument definitions |
| `config.py` | `config` category argument definitions |
| `filtering.py` | `filter` category argument definitions |
| `ha.py` | `ha` category argument definitions |
| `snmpv3.py` | `snmpv3` category argument definitions |
| `cache.py` | `cache` category argument definitions |
| `stats.py` | `stats` category argument definitions |
| `metrics.py` | `metrics` category argument definitions |
| `shadow.py` | `shadow` category argument definitions |
| `failover.py` | `failover` category argument definitions |
| `sync.py` | `sync` category argument definitions |
| `legacy.py` | Hidden backward-compatible flat flags (suppressed from help) |

#### `core/` - Core Definitions

Shared types, constants, exceptions, and infrastructure used across all modules.

| Module | Purpose |
|--------|---------|
| `constants.py` | `FORWARD_SOURCE_PORT` (10162), ASN.1 tags, queue sizes |
| `exceptions.py` | `TrapNinjaError`, `ConfigurationError`, `HAError`, etc. |
| `types.py` | `PacketData`, `Destination`, `ForwardingResult` dataclasses |
| `optional_modules.py` | Centralised lazy-loading registry for optional dependencies |
| `service_init.py` | 15-phase `ServiceInitializer` breaking up run_service() |
| `capture.py` | Capture mode determination and handling |
| `fragmentation.py` | Packet fragmentation support |

#### `ha/` - High Availability

Primary/Secondary clustering with automatic failover.

| Module | Purpose |
|--------|---------|
| `api.py` | Public functions: `initialize_ha()`, `shutdown_ha()`, `is_forwarding_enabled()` |
| `cluster.py` | `HACluster` class with heartbeat, election, state management |
| `config.py` | `HAConfig` dataclass, `load_ha_config()`, `save_ha_config()` |
| `messages.py` | `HAMessage`, `HAMessageType` for inter-node communication |
| `state.py` | `HAState` enum (PRIMARY, SECONDARY, STANDALONE, etc.) |
| `sync/manager.py` | `ConfigSyncManager` for config replication between nodes |
| `sync/config_bundle.py` | `SharedConfig` types, shared vs local config definitions |

### `metrics/` - Prometheus Metrics

Prometheus-compatible metrics collection and textfile/JSON export.

| Module | Purpose |
|--------|---------|
| `collector.py` | Metrics collection from service components |
| `config.py` | Metrics configuration and settings |
| `exporter.py` | Prometheus textfile and JSON metric export |

#### `processing/` - Packet Processing

High-performance packet handling pipeline.

| Module | Purpose |
|--------|---------|
| `parser.py` | Fast SNMP parsing with direct byte scanning |
| `forwarder.py` | `SocketPool` for connection reuse, raw socket forwarding |
| `worker.py` | `PacketWorker` threads, batch processing |
| `stats.py` | `ProcessingStats` counters and processing windows |
| `config_cache.py` | Configuration caching for hot-path performance |
| `packet_handler.py` | Refactored packet handling logic |

**Key Features:**
- Fast-path optimization for SNMPv2c
- Socket pooling reduces socket creation overhead where raw sockets are available
- Statistics update in-process; performance is workload- and environment-dependent

#### `stats/` - Granular Statistics

Per-IP, per-OID, and per-destination statistics collection.

| Module | Purpose |
|--------|---------|
| `collector.py` | `GranularStatsCollector`, file export, LRU bounds |
| `models.py` | `IPStats`, `OIDStats`, `DestinationStats`, `RateTracker` |
| `api.py` | Statistics query functions |

**Key Features:**
- Per-source IP: trap counts, rates, top OIDs, peak rates
- Per-OID: trap counts, rates, unique source count
- Per-destination: forward counts, failure rates
- Per-entity limits with LRU eviction; total process memory is not a hard bound
- Prometheus and JSON export

---

## Deployment Model

### What Gets Deployed

Only the contents of `src/` are deployed to the target system:

```
/opt/trapninja/               # trapninja_dest
├── trapninja.py              # Entry point
├── VERSION                   # Version file
├── trapninja/                # Python package
│   ├── cache/                # Caching module
│   ├── cli/                  # CLI module
│   ├── core/                 # Core module
│   ├── ha/                   # HA module
│   ├── metrics/              # Metrics module
│   ├── processing/           # Processing module
│   ├── stats/                # Statistics module
│   └── *.py                  # Top-level modules
└── (runtime configuration supplied separately)
```

### Configuration Directory

Site-specific configurations are stored separately, normally under `/etc/trapninja/`:

```
/etc/trapninja/               # trapninja_config_dest
├── trapninja.json            # Main configuration
├── destinations.json         # Forward destinations
├── blocked_ips.json          # Blocked source IPs
├── blocked_traps.json        # Blocked OIDs
├── redirected_ips.json       # IP redirection rules
├── redirected_oids.json      # OID redirection rules
├── redirected_destinations.json  # Redirect targets
├── ha_config.json            # HA settings
├── cache_config.json         # Redis cache settings
├── capture_config.json       # Fragment reassembly settings
├── shadow_config.json        # Shadow mode settings
├── listen_ports.json         # UDP ports to listen on
├── metrics_config.json       # Metrics output and labels
└── diagnostics_config.json  # Optional pipeline timing
```

`stats_config.json` and `sync_config.json` are not loaded by the daemon and are not listed as runtime configuration files. Granular statistics use fixed collector defaults (10,000 IPs, 5,000 OIDs, 100 destinations) and inherit global labels from `metrics_config.json`.

### Directory Purposes

| Directory | Purpose | Deployed? |
|-----------|---------|-----------|
| `src/` | Production code | Yes |
| `src/trapninja/` | Python package | Yes |
| `config.example/` | Example configurations | No |
| `dev/` | Development files | No |
| `docs/` | Documentation | No |

### Deployment Automation

Production deployment automation is maintained outside this repository. This
repository provides the Python package, example configuration, and offline
package scripts; consult the deployment repository for authoritative playbooks,
inventory, and service templates.

### Air-Gapped Deployment

For systems without internet access:

1. **On build machine**: Download packages using `dev/scripts/download-packages.sh`
2. **Transfer**: Copy packages and `src/` directory to target
3. **On target**: Install packages using `dev/scripts/install-packages.sh`
4. **Deploy**: Copy `src/` contents to `/opt/trapninja/`

---

## Key Design Decisions

### 1. Single Source of Truth for Forwarding

All packet forwarding uses functions from `processing/forwarder.py` with:
- Centralized destination management
- Consistent source port (`FORWARD_SOURCE_PORT = 10162`)
- Inbound-only capture (BPF `inbound` / PACKET_OUTGOING check) prevents re-capture loops

### 2. HA Check at Processing Time

HA state is checked when processing packets, not when queuing:
- Handles all capture modes consistently
- Eliminates race conditions during state changes
- SECONDARY nodes cache traps for potential failover replay

### 3. Node-Local Statistics

Granular statistics are maintained independently on each node. The collector
updates counters and per-entity state in process; exports and stale-entry
cleanup run separately. Cross-node statistics synchronization is not
implemented.

### 4. Raw Socket Forwarding

Primary forwarding prefers raw sockets when available. Any claimed speedup
relative to Scapy is environment-dependent and is not guaranteed:
- Direct kernel interface
- Minimal packet construction overhead
- Falls back to Scapy when raw sockets unavailable

### 5. Queue-Based Processing

Decouples capture from processing:
- Handles burst traffic (alarm floods)
- Queue capacity: 200,000 packets
- Non-blocking capture threads

### 6. Modular Package Structure

Each major feature is a self-contained package:
- `cache/` - Redis caching with failover replay
- `cli/` - Command-line interface
- `core/` - Shared types and constants
- `ha/` - High availability with config sync
- `metrics/` - Prometheus metrics collection and export
- `processing/` - Packet processing pipeline
- `stats/` - Granular statistics collection

### 7. Optional Modules Registry

`core/optional_modules.py` provides a centralised lazy-loading registry that replaces scattered try/except import blocks throughout the codebase. Modules like cache, metrics, and HA are loaded on demand with automatic fallback when dependencies are unavailable. This eliminates boilerplate, provides a single point of control for feature availability, and makes the system testable in minimal-dependency environments.

---

## Performance Targets

| Metric | Target | Notes |
|--------|--------|-------|
| Throughput | 10,000+ traps/sec | Target only; validate with representative load tests |
| Queue Capacity | 200,000 packets | Handles alarm floods |
| Failover Time | <3 seconds | Target; depends on configuration and environment |
| Memory | <500MB | Target; measure under deployment workload |
| CPU (with eBPF) | <30% | Target at 10k traps/sec; not verified here |
| Drop Rate | <0.1% | Target; not a guarantee |

These are engineering goals, not published benchmark results or availability guarantees.

---

## Deployment Architecture

```mermaid
graph TD
    subgraph ProductionCluster ["Production HA Cluster"]
        subgraph PrimaryServer ["Primary Server - 10.234.83.133"]
            Primary["🟢 TrapNinja Primary<br/>State: PRIMARY<br/>Forwarding: ENABLED"]
            PrimaryRedis[("Redis Primary<br/>Port 6379")]
        end

        subgraph SecondaryServer ["Secondary Server - 10.234.83.134"]
            Secondary["🟡 TrapNinja Secondary<br/>State: SECONDARY<br/>Forwarding: DISABLED"]
            SecondaryRedis[("Redis Secondary<br/>Port 6379")]
        end
    end

    subgraph NetworkInfra ["Network Infrastructure"]
        VIP["🌐 Virtual IP<br/>Trap Reception"]
        NE["🖧 Network Elements<br/>SNMP Sources"]
    end

    subgraph MonitoringTargets ["Monitoring Destinations"]
        VoiceNOC["🎧 Voice NOC<br/>UDP 162"]
        BroadbandNOC["🌐 Broadband NOC<br/>UDP 162"]
        TransNOC["📡 Transmission NOC<br/>UDP 162"]
    end

    subgraph MonitoringStack ["Monitoring Stack"]
        Prometheus["📊 Prometheus<br/>Metrics Collection"]
        Grafana["📈 Grafana<br/>Dashboards"]
    end

    NE -->|"SNMP Traps"| VIP
    VIP -->|"UDP 162"| Primary
    VIP -.->|"UDP 162"| Secondary

    Primary <-->|"TCP 60006<br/>TLS 1.3 by default; authenticated heartbeat and config sync"| Secondary
    Primary --> PrimaryRedis
    Secondary --> SecondaryRedis

    Primary -->|"Forwarded Traps"| VoiceNOC
    Primary -->|"Forwarded Traps"| BroadbandNOC
    Primary -->|"Forwarded Traps"| TransNOC

    Primary -->|".prom textfile<br/>node_exporter"| Prometheus
    Secondary -->|".prom textfile<br/>node_exporter"| Prometheus
    Prometheus --> Grafana

    classDef primary fill:#c8e6c9,stroke:#2e7d32,stroke-width:3px
    classDef secondary fill:#fff9c4,stroke:#f9a825,stroke-width:2px
    classDef external fill:#e1f5fe,stroke:#0277bd,stroke-width:2px
    classDef monitoring fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px

    class Primary,PrimaryRedis primary
    class Secondary,SecondaryRedis secondary
    class VIP,NE,VoiceNOC,BroadbandNOC,TransNOC external
    class Prometheus,Grafana monitoring
```

**Deployment Specifications:**

| Component | Primary Server | Secondary Server |
|-----------|---------------|------------------|
| IP Address | 10.234.83.133 | 10.234.83.134 |
| HA Priority | 150 (higher) | 100 (lower) |
| HA Mode | primary | secondary |
| Redis | localhost:6379 | localhost:6379 |
| Cache Retention | 2 hours | 2 hours |

---

## System Requirements

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 4 cores | 8+ cores |
| Memory | 2 GB | 4+ GB |
| Disk | 10 GB | 50+ GB (for cache) |
| Network | 1 Gbps | 10 Gbps |
| OS | RHEL 8/9 | RHEL 8/9 |
| Python | 3.12+ | Python 3.12 with `-O` in production |

Resource figures are planning recommendations, not measured minimums; validate
them with representative deployment loads.

---

## API / CLI Reference Summary

TrapNinja exposes functionality through a hierarchical subcommand CLI and a Unix socket control interface for programmatic access.

> **Note on legacy flags:** Hidden backward-compatible flat flags (`--start`, `--block-ip`, `--ha-status`, etc.) are supported for existing automation but do not appear in `--help` output. All new usage and documentation should use the subcommand interface below.

### Command Structure

```
trapninja <category> <command> [options]
```

Use `trapninja --help` for a category overview or `trapninja <category> --help` for category-specific detail.

---

### `daemon` — Service Control

```
trapninja daemon start [--interface IF] [--ports PORTS] [--shadow-mode] [--mirror-mode] [--parallel] [--log-level LEVEL]
trapninja daemon stop
trapninja daemon restart
trapninja daemon status
trapninja daemon foreground
trapninja --debug daemon foreground  # Enable debug logging
trapninja daemon config [--validate]
trapninja daemon queue-stats
```

---

### `config` — View Configuration

```
trapninja config show [--json] [--brief]
trapninja config destinations [--json]
trapninja config blocked-ips [--json]
trapninja config blocked-oids [--json]
trapninja config redirected-ips [--json]
trapninja config redirected-oids [--json]
trapninja config redirect-dests [--json]
trapninja config listen-ports [--json]
trapninja config validate
```

`trapninja daemon config --validate` is accepted for compatibility; prefer
`trapninja config validate` for new usage.

---

### `filter` — IP and OID Filtering / Redirection

```
# IP blocking
trapninja filter block-ip <IP>
trapninja filter unblock-ip <IP>
trapninja filter list-blocked-ips

# OID blocking
trapninja filter block-oid <OID>
trapninja filter unblock-oid <OID>
trapninja filter list-blocked-oids

# IP redirection
trapninja filter redirect-ip <IP> --tag <TAG>
trapninja filter unredirect-ip <IP>
trapninja filter list-redirected-ips

# OID redirection
trapninja filter redirect-oid <OID> --tag <TAG>
trapninja filter unredirect-oid <OID>
trapninja filter list-redirected-oids

# Redirect destination groups
trapninja filter add-redirect-dest --tag <TAG> --ip <IP> --port <PORT>
trapninja filter remove-redirect-dest --tag <TAG> --ip <IP> --port <PORT>
trapninja filter list-redirect-dests
```

---

### `ha` — High Availability

```
trapninja ha configure --mode <primary|secondary> --peer <IP> [--peer-port PORT] [--listen-port PORT] [--priority N]
trapninja ha status
trapninja ha promote [--force]
trapninja ha demote
trapninja ha force-failover
trapninja ha disable
```

---

### `sync` — Configuration Synchronisation (HA)

```
trapninja sync now [--force]
trapninja sync status
```

---

### `cache` — Trap Caching and Replay

```
trapninja cache status
trapninja cache query --destination <NAME> --from <TIME> --to <TIME> [--limit N]
trapninja cache replay --destination <NAME> --from <TIME> --to <TIME> [--replay-to HOST:PORT] [--rate-limit N] [--dry-run] [--oid-filter OID] [--source-filter IP] [--exclude-oid OID]
trapninja cache clear [--destination <NAME>]
trapninja cache trim
```

Time values accept relative formats (e.g. `"-2h"`, `"14:30"`) and `now`.

---

### `failover` — Failover Gap Detection and Replay

```
trapninja failover status
trapninja failover detect
trapninja failover replay [--destination NAME] [--from TIME] [--to TIME] [--rate-limit N] [--dry-run]
```

---

### `stats` — Granular Statistics

```
trapninja stats summary
trapninja stats top-ips [-n COUNT] [-s SORT]
trapninja stats top-oids [-n COUNT] [-s SORT]
trapninja stats ip <IP> [--oids N]
trapninja stats oid <OID> [--sources N]
trapninja stats destinations
trapninja stats dashboard
trapninja stats export [-f json|prometheus] [-o FILE]
trapninja --yes stats reset
trapninja stats debug
```

Sort options: `total` (default), `rate`, `peak`, `blocked`, `recent`.

---

### `metrics` — Prometheus Metrics Configuration

```
trapninja metrics show [--json] [--pretty]
trapninja metrics config
trapninja metrics set-dir <DIRECTORY>
trapninja metrics add-label --name <NAME> --value <VALUE>
trapninja metrics remove-label <NAME>
trapninja metrics set-interval <SECONDS>
```

---

### `shadow` — Shadow / Mirror Mode

```
trapninja shadow status
trapninja shadow export
```

Shadow and mirror modes are started via `trapninja daemon start --shadow-mode` or `--mirror-mode`.

---

### `snmpv3` — SNMPv3 Credential Management

```
trapninja snmpv3 add-user --username <USER> --engine-id <HEX> [--auth-protocol PROTO] [--auth-passphrase PASS] [--priv-protocol PROTO] [--priv-passphrase PASS]
trapninja snmpv3 remove-user --username <USER> --engine-id <HEX>
trapninja snmpv3 list-users
trapninja snmpv3 show-user --username <USER> --engine-id <HEX>
trapninja snmpv3 status
trapninja snmpv3 test-decrypt --trap-file <PATH> [--community COMMUNITY] [--convert] [--output FILE]
```

Auth protocols: `NONE`, `MD5`, `SHA` (default), `SHA224`, `SHA256`, `SHA384`, `SHA512`.
Privacy protocols: `NONE`, `DES`, `AES128` (default), `AES192`, `AES256`.
DES remains available for RFC 3414 interoperability; `3DES` is rejected because
the previous implementation incorrectly used the DES cipher for that setting.

---

### Prometheus Metrics Endpoint

```
*.prom file    Prometheus-format metrics for node_exporter textfile collector
```

Key metrics exposed:

| Metric | Type | Description |
|--------|------|-------------|
| `trapninja_traps_received_total` | Counter | Total traps received |
| `trapninja_traps_forwarded_total` | Counter | Total traps forwarded |
| `trapninja_traps_blocked_total` | Counter | Total traps blocked |
| `trapninja_traps_redirected_total` | Counter | Total traps redirected |
| `trapninja_queue_depth` | Gauge | Current packet queue depth |
| `trapninja_ha_is_primary` | Gauge | Whether this node is PRIMARY (1/0) |
| `trapninja_ha_is_forwarding` | Gauge | Whether this node is actively forwarding (1/0) |

---

## Constants Reference

Key constants in `core/constants.py`:

```python
FORWARD_SOURCE_PORT = 10162  # Distinct from trap port 162
DEFAULT_TRAP_PORT = 162
DEFAULT_QUEUE_SIZE = 200000
MAX_QUEUE_SIZE = 500000
# Startup selects min(cpu_count() * 2, 32) processing workers.

# ASN.1 tags for SNMP parsing
ASN1_SEQUENCE = 0x30
ASN1_INTEGER = 0x02
ASN1_OCTET_STRING = 0x04
ASN1_OID = 0x06
```

---

## Related Documentation

| Document | Contents |
|----------|----------|
| [CLI.md](CLI.md) | Full CLI reference |
| [CLI_MODULE.md](CLI_MODULE.md) | CLI module architecture |
| [HA.md](HA.md) | High Availability configuration |
| [CACHE.md](CACHE.md) | Redis cache setup |
| [FAILOVER_REPLAY.md](FAILOVER_REPLAY.md) | Failover replay system |
| [GRANULAR_STATS.md](GRANULAR_STATS.md) | Statistics system |
| [METRICS.md](METRICS.md) | Prometheus metrics |
| [CONFIG.md](CONFIG.md) | Configuration reference |
| [CONFIG_SYNC.md](CONFIG_SYNC.md) | Config sync between HA nodes |
| [SHADOW_MODE.md](SHADOW_MODE.md) | Shadow/mirror mode |
| [SNMPV3_CREDENTIALS.md](SNMPV3_CREDENTIALS.md) | SNMPv3 setup |
| [INSTALL.md](INSTALL.md) | Installation instructions |
| [USER_GUIDE.md](USER_GUIDE.md) | Operations guide |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Problem diagnosis |

---

*This document consolidates the former ARCHITECTURE.md, ARCHITECTURE_BRIEF.md, and DIRECTORY_STRUCTURE.md.*
