# CYBERSHARK DEFENSE AI — MODULE INTEGRATION MATRIX
**Scope**: Inter-Module Communication, Event Routing, and Operational Handshakes  
**Target Architecture**: Enterprise SOC Platform (25 Integrated Modules)  
**Classification**: Proprietary Commercial Technical Reference

---

## 1. System Integration Overview

CyberShark Defense AI connects 25 distinct modules into a unified, synchronized operational fabric. No module operates in isolation; telemetry flows deterministically from edge collectors through indexing, correlation, automated containment, and immutable audit recording.

```mermaid
graph LR
    FW[Forwarder] --> RX[Receiver Pipeline]
    RX --> ES[Event Store & Ring Buffer]
    ES --> CSQL[CSQL Search Engine]
    ES --> DET[Detection Engine]
    DET --> ALRT[Alert Manager]
    ALRT --> INC[Incident Management]
    INC --> EVD[Evidence Intelligence]
    INC --> AST[Asset & Vulnerability]
    INC --> SOAR[Policy SOAR Engine]
    SOAR --> AUD[Cryptographic Audit Log]
    IAM[Argon2id IAM & RBAC] -. Enforces Permissions .-> CSQL
    IAM -. Enforces Permissions .-> INC
    IAM -. Enforces Permissions .-> SOAR
    IAM -. Logs Identity Actions .-> AUD
```

---

## 2. Cross-Module Interaction Matrix

| Upstream Module | Downstream Module | Communication Mechanism | Payload / Data Handshake | Operational Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| **Edge Forwarder** | **Receiver Pipeline** | HTTP/2 REST (`POST /batch`) with Bearer Token | JSON Batch of ECS-normalized events with client sequence numbers | Zero log loss with checkpointed server acknowledgments |
| **Receiver Pipeline** | **Event Store** | In-Memory Ring Buffer / Async Worker | Raw structured event dictionaries with timestamp & source metadata | Sub-10ms event indexing into queryable memory rings |
| **Receiver Pipeline** | **Detection Engine** | Direct Function Call / Event Bus | Event payload evaluated against active rules | Real-time pattern evaluation with zero processing lag |
| **Detection Engine** | **Alert Manager** | Internal Pipeline / Database Insert | Generated `DetectionAlertModel` with severity & MITRE technique | Alert deduplication and correlation within sliding time window |
| **Alert Manager** | **Incident Management** | Relational Link (`alert_ids`) | Alert aggregation triggering `IncidentModel` generation | Critical alerts automatically escalate to active incidents |
| **Incident Management** | **Evidence Intelligence** | Relational Link (`evidence_ids`) | `EvidenceModel` with SHA-256 hash & trust scoring | Cryptographic proof preserved for forensic chain of custody |
| **Incident Management** | **Asset Management** | Relational Link (`affected_asset_ids`) | `AssetModel` records (IP, hostname, OS, risk score) | Blast radius computed across network topology |
| **Incident Management** | **SOAR Engine** | Relational Link (`soar_action_id`) | `SOARActionModel` containment recommendations | Actions evaluated against organizational safety policies |
| **SOAR Engine** | **Audit Logger** | Direct API (`log_audit_event`) | Execution result, actor, previous block hash, approval stamp | SOC 2 Type II tamper-evident action recording |
| **IAM & RBAC** | **All API Routers** | FastAPI Dependencies (`get_current_user`, `require_permission`) | Decoded JWT payload, database status check, role permission mask | Fail-closed denial on invalid, suspended, or unprivileged callers |
| **IAM & RBAC** | **Audit Logger** | Direct API (`log_audit_event`) | Login successes, failures, password resets, session revocations | Comprehensive administrative audit history |
| **Event Store** | **CSQL Search** | In-Memory Pipe Evaluator | Streaming event iterator filtered by tenant and time range | Sub-second pipelined query execution |
| **System Health** | **All Modules** | Diagnostics Probe / Memory Counter | Buffer capacities, thread pools, query latency, database status | Instant operational anomaly detection |

---

## 3. Mandatory Enterprise Workflow Scenarios

### Workflow 1: Edge Intrusion to Automated Containment
1. **Detection**: Edge Forwarder transmits Windows Event 4625 (Failed Logon).
2. **Correlation**: Detection Engine observes 5 failed attempts in 30 seconds followed by Event 4624 (Successful Logon) from an external IP -> Triggers Alert `ALT-BRUTE-FORCE`.
3. **Escalation**: Alert Manager groups events into Incident `INC-BRUTE-FORCE-001`.
4. **Evidence Pinning**: Evidence Intelligence hashes the raw event payloads and anchors them with SHA-256 signatures.
5. **SOAR Proposal**: SOAR Engine proposes `ISOLATE_ENDPOINT` on the target workstation.
6. **Policy Evaluation**: Policy `IR-004` requires L3 Analyst approval for endpoint isolation.
7. **Approval & Execution**: L3 Analyst reviews blast-radius simulation, approves action; SOAR Engine executes network quarantine and logs immutable entry to Audit Ledger.

### Workflow 2: Administrative Password Management & Instant Session Revocation
1. **Admin Trigger**: Administrator opens User Management (`/users`), selects target analyst, and clicks "Password".
2. **Key Generation**: Admin clicks "Generate Strong Password"; system generates a secure 16-character string.
3. **Hash Storage**: Backend encrypts new password with Argon2id and updates `UserModel.password_hash`.
4. **Session Invalidation**: Database updates all matching records in `sessions` table to `is_revoked = True`.
5. **Immediate Disconnect**: The target user's next API request returns HTTP 401 Unauthorized immediately.
6. **Audit Registration**: Audit Logger records `ADMIN_RESET_USER_PASSWORD` with SHA-256 chaining.
