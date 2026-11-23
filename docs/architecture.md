# CyberShark Defense — System Architecture Document

## 1. High-Level Architectural Flow

```mermaid
flowchart TD
    subgraph Endpoints["Authorized Endpoints (5-10 Target Scope)"]
        W[Windows Workstations / Servers<br/>Event Logs & Sysmon]
        L[Linux Servers / Containers<br/>Auth.log & Syslog]
        N[Web Servers & Apps<br/>Nginx / Apache / Custom]
    end

    subgraph Forwarder["CyberShark Forwarder (Python Agent)"]
        TC[Telemetry Collectors]
        CQ[Persistent Local Checkpoint & Disk Buffer]
        TX[Batch Encrypted Transmitter with Retries]
        TC --> CQ --> TX
    end

    W --> TC
    L --> TC
    N --> TC

    subgraph Ingestion["FastAPI Secure Receiver Gateway"]
        E_API["/api/v1/forwarders/enroll"]
        H_API["/api/v1/forwarders/heartbeat"]
        EV_API["/api/v1/forwarders/{id}/events"]
        VAL[Schema Validation & Deduplication]
        D_QUEUE[Durable Event Ingestion Queue]
    end

    TX -- "TLS / HTTPS Bearer Auth" --> EV_API
    EV_API --> VAL --> D_QUEUE

    subgraph Processing["Processing & Correlation Pipeline"]
        NORM[Event Normalization Engine]
        HASH[SHA-256 Cryptographic Hash & Provenance]
        INDEX[Event Indexing & Inverted Search Tables]
        RULES[Deterministic Correlation & Detection Rules Engine]
        WS_BC[WebSocket Broadcaster (/ws)]
    end

    D_QUEUE --> NORM --> HASH --> INDEX
    HASH --> RULES
    NORM --> WS_BC

    subgraph Storage["Persistence Layer"]
        SQL[(PostgreSQL / SQLite Database<br/>Users, Roles, Incidents, Assets, Alerts, SOAR)]
        EVENT_STORE[(CyberShark Event Store / OpenSearch<br/>Time-Series Indexed Telemetry)]
    end

    INDEX --> EVENT_STORE
    RULES --> SQL

    subgraph Intelligence["AI & Search Intelligence Layer"]
        NL_PLANNER[Natural Language Query Planner]
        AI_ANALYST[AI Evidence Filter & Trust Scorer]
        SOAR_ENGINE[Policy-Governed SOAR Orchestrator]
    end

    EVENT_STORE --> NL_PLANNER
    EVENT_STORE --> AI_ANALYST
    SQL --> SOAR_ENGINE

    subgraph Presentation["Frontend SOC Console (React + Vite)"]
        DASH[Live SIEM Dashboard & Monitor]
        SEARCH_UI[Natural Language Search UI]
        INC_UI[Incident Investigation & Evidence Graph]
        SOAR_UI[Approval Queue & Playbook Manager]
    end

    WS_BC -.-> DASH
    NL_PLANNER <--> SEARCH_UI
    AI_ANALYST <--> INC_UI
    SOAR_ENGINE <--> SOAR_UI
```

---

## 2. Component Descriptions

### 2.1 CyberShark Forwarder (`cybershark_forwarder/`)
- **Telemetry Collectors**: Tail log files, read Windows Event Channels using standard APIs, capture Linux auth/syslog.
- **Local Bounded Buffer**: Implemented with atomic file-backed queues and persistent checkpointing so process terminations or system reboots do not discard unacknowledged telemetry.
- **Transmitter**: Batches up to 100 events or flushes every 2 seconds; retries with exponential backoff on HTTP 429/503/network disconnects.

### 2.2 Secure Receiver (`backend/api/routers/forwarders.py`)
- Authenticates forwarder requests via enrollment tokens and unique forwarder IDs.
- Validates JSON event batches against strict Pydantic schemas.
- Filters out duplicate event IDs.
- Streams events immediately to connected SOC analysts via WebSocket `/ws`.

### 2.3 Event Store & Indexing Engine (`backend/engine/event_store.py`)
- High-performance, thread-safe in-process indexed event store with:
  - Time-range indexing (epoch milliseconds).
  - Inverted field indexes (`host`, `user`, `source_ip`, `destination_ip`, `severity`, `source`, `event_type`).
  - Full-text search over `raw_log` and message content.
  - Pluggable OpenSearch backend adapter for clustered multi-node scaling.

### 2.4 Deterministic Detection Engine (`backend/engine/detection_engine.py`)
- Evaluates rules on the normalized event stream in real time.
- Sliding-window correlation: Detects repeated failures, horizontal sweeps, and sequence matches (e.g. Failure -> Success from identical IP).
- Creates evidence-grounded Alert objects and links them to Incidents.

### 2.5 Natural Language Query Planner (`backend/engine/nl_search.py`)
- Translates conversational queries into deterministic AST (Abstract Syntax Tree) query plans with explicit filters, bounds, and limits.
- Pre-execution validation prevents arbitrary execution or resource exhaustion.
- Executes against indexed records and generates grounded summaries citing exact event IDs.

### 2.6 SOAR Engine (`backend/engine/soar_engine.py`)
- Executes response playbooks with safety gates: Simulation -> Impact Estimation -> Policy Verification -> Human Approval -> Execution -> Outcome Verification -> Cryptographic Audit Log.

---

## 3. SMB Workload & Scalability Architecture (100–2,000 Concurrent Users)

### 3.1 Workload Dimension Partitioning
To guarantee predictable latency without over-provisioning infrastructure, the platform cleanly segregates distinct operational workloads:

| Workload Dimension | Small Tier (100 Users) | Medium Tier (500–1,000 Users) | Enterprise SMB (2,000 Users) |
| :--- | :--- | :--- | :--- |
| **Concurrent Web Users** | 100 active analysts | 500–1,000 analysts & auditors | 2,000 concurrent application users |
| **Monitored Endpoints** | 250 endpoints/servers | 1,500 endpoints/servers | 5,000 endpoints/servers |
| **Ingestion Rate (EPS)** | 1,000–2,500 EPS | 5,000–15,000 EPS | 25,000–50,000 EPS |
| **Daily Telemetry Volume** | ~50 GB / day | ~250 GB / day | ~1 TB / day |
| **Search Concurrency** | 10–25 concurrent queries | 50–150 concurrent queries | 300–500 concurrent queries |
| **Hot Storage Retention** | 30 days | 60 days | 90 days |
| **Warm/Cold Archive** | 365 days (compressed) | 365 days (compressed) | 7 years (regulatory compliance) |

### 3.2 Stateless API & Connection Pooling
- **Stateless FastAPI Replicas**: The application container (`backend.main:app`) is completely stateless. Session state is managed via cryptographically signed JWT tokens with server-side revocation checks via Redis or in-memory sets. Multiple FastAPI instances run behind an Nginx or HAProxy reverse proxy.
- **Database Connection Pooling**: PostgreSQL connections are pooled via SQLAlchemy `QueuePool` with bounded pool sizes (e.g. `pool_size=20, max_overflow=30` per replica) and statement timeouts to prevent connection starvation.
- **Worker Concurrency**: In production, Uvicorn runs with multiple worker processes (`uvicorn --workers 4 backend.main:app`) or under Gunicorn process management.

---

## 4. Persistence Layer & Data Boundaries (PostgreSQL vs. OpenSearch)

To preserve data integrity, performance, and transactional isolation, CyberShark Defense enforces strict data ownership boundaries:

```mermaid
graph LR
    subgraph PostgreSQL["PostgreSQL 16 (Authoritative Metadata Store)"]
        U[Users, Roles, RBAC Permissions]
        S[Sessions & Revocation Lists]
        A[Assets & Endpoint Inventory]
        AL[Alert Records & MITRE Tags]
        I[Incidents & Timeline Events]
        E[Evidence References & Hashes]
        SOAR[Playbooks, Approval Queue, Actions]
        AUD[Cryptographic Audit Trail]
    end

    subgraph OpenSearch["OpenSearch 2.12 (Searchable Event Store)"]
        EV[Raw Security Telemetry Logs]
        INV[Inverted Text & Keyword Indexes]
        AGG[Multi-Bucket Metrics & Histograms]
        GEO[IP Geolocation & Enriched Enums]
    end
```

- **PostgreSQL**: Used for all transactional, relational, and auditable application state. Relies on ACID transactions, foreign key constraints, and strict schema migrations (`alembic`).
- **OpenSearch / EventStore**: Used exclusively for high-volume append-only event indexing, full-text token search, and time-bucket aggregations. Never stores credentials or user passwords.

---

## 5. Deployment Topology & Container Orchestration

### 5.1 Docker Compose Local & Staging Topology
- `cybershark-web`: Nginx reverse proxy serving compiled React/Vite assets, SSL/TLS termination, and WebSocket proxying.
- `cybershark-api`: FastAPI backend container running on Python 3.13.
- `cybershark-db`: PostgreSQL 16 Alpine container with persistent volume.
- `cybershark-opensearch`: Single-node OpenSearch container (or internal in-process EventStore for lightweight environments).
- `cybershark-forwarder`: Standalone Python daemon collecting local logs and streaming to receiver.

### 5.2 Graceful Shutdown & Recovery
- All services handle `SIGTERM` and `SIGINT` signals gracefully.
- The forwarder flushes the in-memory write buffer to disk and commits the latest file offset checkpoint before exiting.
- The receiver finishes in-flight batches before releasing database connections.
