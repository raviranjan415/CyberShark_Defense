# CYBERSHARK DEFENSE AI — ARCHITECTURE & DATA FLOW
**Target Audience**: Enterprise Security Architects, Technical Evaluators, Deployment Engineers  
**Classification**: Proprietary Commercial System Documentation  
**Current Release**: 2.4.0-Commercial

---

## 1. High-Level System Architecture

CyberShark Defense AI is designed with a decoupled, high-performance architecture built for low latency, zero data loss, and multi-tenant cryptographic isolation.

```mermaid
flowchart TD
    subgraph Edge ["Customer Infrastructure / Edge Nodes"]
        A1["Windows Event Forwarder"] --> FW["CyberShark Edge Forwarder"]
        A2["Linux Syslog / Auditd"] --> FW
        A3["Network / Firewall Telemetry"] --> FW
        FW -- "mTLS + Bearer Token (JSON Batch)" --> RX["CyberShark Ingestion Receiver (:8000)"]
    end

    subgraph Pipeline ["Ingestion, Normalization & Storage"]
        RX --> B1["Memory Ring Buffer (Zero Drop Queue)"]
        B1 --> NORM["Schema Normalizer (ECS / CyberShark Schema)"]
        NORM --> IDX["In-Memory Indexer & Time-Bucketed Rings"]
        NORM --> DB[("Relational Storage (SQLite / PostgreSQL)")]
    end

    subgraph Detection ["Analytics & Detection Engine"]
        IDX --> DET["Real-Time Correlation & Detection Rules"]
        DET --> ALRT["Alert Dispatcher & Scoring"]
        ALRT --> INC["Automated Incident Creation"]
    end

    subgraph ControlPlane ["Control Plane & Operations Console"]
        UI["Enterprise React Console (:5173)"] -- "REST API / WebSockets" --> API["FastAPI Gateway"]
        API --> CSQL["CSQL Pipelined Query Engine"]
        API --> IAM["Argon2id IAM & RBAC Engine"]
        API --> SOAR["Policy-Governed SOAR Engine"]
        API --> AUD["Tamper-Evident SHA-256 Audit Logger"]
    end

    CSQL <--> IDX
    SOAR <--> INC
    IAM <--> DB
    AUD <--> DB
```

---

## 2. Ingestion & Forwarder Data Flow

### 2.1 The Forwarder-Receiver Protocol
1. **Enrollment**: The Edge Forwarder contacts `POST /api/v1/receiver/enroll` presenting an organization deployment key. The Receiver generates an ephemeral agent identifier and cryptographic authorization token.
2. **Buffer Enqueueing**: On the agent side, telemetry is written into a bounded circular memory buffer (`ForwarderBuffer`). If network connectivity is lost, events spill to encrypted disk storage with zero dropped logs.
3. **Batch Transmission**: Events are transmitted to `POST /api/v1/receiver/batch` in compressed micro-batches (up to 500 events per request).
4. **Checkpoint Acknowledgment**: The Receiver persists the batch into the central Event Store and returns a transaction checkpoint sequence number. Only after receiving HTTP 200/201 does the forwarder evict the batch from its local ring.

```mermaid
sequenceDiagram
    participant Agent as Edge Forwarder
    participant Receiver as CyberShark Receiver
    participant Ring as Event Store Ring
    participant Engine as Detection Engine

    Agent->>Receiver: POST /api/v1/receiver/batch (Seq #101-150)
    Receiver->>Ring: Insert batch into memory ring
    Receiver->>Engine: Stream events for rule evaluation
    Ring-->>Receiver: Confirm in-memory persistence
    Receiver-->>Agent: HTTP 200 OK (Ack Seq #150, Dropped: 0)
    Agent->>Agent: Evict local events <= Seq #150
```

---

## 3. CSQL Query Processing Engine

The **CyberShark Query Language (CSQL)** provides a familiar Unix-pipeline model optimized for security analytics.

### Syntax Pipeline Architecture:
$$\text{search condition} \;\;|\;\; \text{where predicate} \;\;|\;\; \text{stats aggregation} \;\;|\;\; \text{sort order} \;\;|\;\; \text{head limit}$$

1. **Lexical Analysis & Parsing**: `backend/engine/csql_engine.py` tokenizes the pipeline into distinct stage objects (`SearchStage`, `WhereStage`, `StatsStage`, `SortStage`, `HeadStage`).
2. **Multi-Tenant Filter Injection**: The engine automatically injects the authenticated caller's `org_id` into the root filtering tree, preventing data leakage across organizational boundaries.
3. **Execution Execution Stages**:
   - **Stage 1 (Search / Filter)**: Executes indexed matching on `timestamp`, `event_type`, `severity`, and `source_ip`.
   - **Stage 2 (Where)**: Evaluates complex Boolean expressions (`==`, `!=`, `>`, `<`, `contains`).
   - **Stage 3 (Stats Aggregation)**: Performs vector aggregations (`count`, `avg`, `min`, `max`, `sum`) grouped by discrete dimensions (e.g., `by user`, `by source_ip`).
   - **Stage 4 (Sort & Head)**: Orders results and truncates to the requested result slice.

---

## 4. Multi-Tenant Cryptographic Isolation

CyberShark enforces multi-tenancy at every architectural layer:

1. **Data Ingress**: Ingested events are stamped with the authenticated forwarder's immutable `org_id`.
2. **Storage Separation**: Database rows in `events`, `incidents`, `evidence_items`, `connectors`, `soar_actions`, and `audit_entries` maintain an indexed `org_id Column(String(64), nullable=False)`.
3. **Query Gatekeeper**: The API dependencies (`get_current_user`, `require_permission`) extract the authenticated tenant context from the verified JWT. Any query without an explicit match is rejected fail-closed.
4. **Audit Immutability**: Audit entries form discrete cryptographic hash chains per organization.

---

## 5. IAM, Authentication & Session Security

### 5.1 Password Hashing & Encryption
- Passwords are encrypted exclusively using **Argon2id** (RFC 9106 recommended parameters: memory cost 64MB, 3 iterations, 4 parallelism threads). Plaintext passwords never touch logs, storage, or external APIs.
- Users can authenticate interchangeably with their canonical **User ID** (`CSDSADMIN_1011`) or registered security email (`admin@cybershark.defense`).

### 5.2 Session Invalidation & Device Trust
- **JWT Verification**: Tokens are signed using HMAC-SHA256 with key rotation support.
- **Server-Side Session Store**: The `sessions` table tracks `token_hash`, `user_id`, `ip_address`, `expires_at`, and `is_revoked`.
- **Immediate Revocation**: Modifying user status to `SUSPENDED` or `LOCKED`, changing passwords, or clicking "Revoke Sessions" immediately flips `is_revoked = True` in the database, rejecting all subsequent requests in under 1 millisecond.
- **Trusted Device Fingerprinting**: When "Remember this trusted device" is selected, the device fingerprint is combined with the user ID (`f"{user.id}:{client_ip}:{user_agent}"`), SHA-256 hashed, and validated on future logins to detect suspicious location changes.

---

## 6. Tamper-Evident SHA-256 Audit Trail

To meet the strictest regulatory standards, the CyberShark Audit Logger links each record into a cryptographic hash blockchain:

$$H_n = \text{SHA-256}\Big( H_{n-1} \;\|\; \text{timestamp} \;\|\; \text{actor} \;\|\; \text{role} \;\|\; \text{action} \;\|\; \text{entity} \;\|\; \text{status} \;\|\; \text{metadata} \Big)$$

If any entry in `audit_entries` is altered, inserted, or removed, the verification endpoint `GET /api/v1/audit/verify` detects the hash mismatch and alerts SOC leadership of unauthorized database tampering.

---

## 7. Policy-Governed SOAR Architecture

To prevent destructive automated actions, CyberShark incorporates a three-tier safety gate:

```mermaid
stateDiagram-v2
    [*] --> Recommendation: Detection Rule Triggers Action
    Recommendation --> Simulation: Run Blast Radius Check
    Simulation --> PolicyGate: Evaluate Safety Policy
    PolicyGate --> AutoExecution: Low Risk (e.g. Block Perimeter IP)
    PolicyGate --> ApprovalRequired: High Risk (e.g. Host Isolation)
    ApprovalRequired --> Approved: L3 Analyst Authorization
    ApprovalRequired --> Rejected: Analyst Denies Action
    Approved --> Execution: API Containment Dispatched
    Execution --> Verification: Health Check Confirming Effect
    Verification --> Completed: Action Logged to Audit Chain
    Verification --> Rollback: Health Check Failed -> Auto Rollback
    AutoExecution --> Completed
    Rejected --> [*]
    Completed --> [*]
    Rollback --> [*]
```
