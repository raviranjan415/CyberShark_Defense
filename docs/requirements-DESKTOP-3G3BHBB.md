# CyberShark Defense — System Requirements Specification (SRS)

## 1. Project Overview & Scope
**CyberShark Defense** is an AI-assisted Security Information and Event Management (SIEM), Security Operations Center (SOC) investigation console, and Security Orchestration, Automation, and Response (SOAR) platform.
It collects genuine security telemetry from authorized endpoints (Windows, Linux, web servers, EDR), indexes and normalizes events, enables natural-language search grounded in real event evidence, executes deterministic correlation detection rules, and supports policy-governed automated incident response.

---

## 2. Stakeholders & User Roles (RBAC)

| Role | Description | Core Permissions |
| :--- | :--- | :--- |
| **SUPER_ADMIN** | Platform Administrator | Manage users, roles, system settings, global connectors, forwarder enrollment & revocation, data retention. |
| **L3_ANALYST** | Lead Threat Hunter / Incident Commander | Advanced threat hunting, detection rule authoring, final approval of high-impact SOAR containment actions. |
| **L2_ANALYST** | Senior SOC Investigator | Deep incident investigation, evidence verification, requesting SOAR actions, cross-source correlation. |
| **L1_ANALYST** | SOC Triage Analyst | Real-time event monitoring, triage of alerts, natural-language search queries, escalation of verified incidents. |
| **AUDITOR** | Compliance & Trust Auditor | Read-only access to audit logs, cryptographic evidence hashes, provenance trails, and compliance reports. |
| **EMPLOYEE** | Standard User | Restricted view of assigned workstation assets and self-service telemetry validation. |

---

## 3. Functional Requirements (FR)

### FR-1: Telemetry Collection & Forwarder
- **FR-1.1**: Deploy a lightweight, least-privilege Python-based forwarder (`cybershark_forwarder`) for Windows and Linux endpoints.
- **FR-1.2**: Support Windows Event Logs, Sysmon, Linux Syslog/auth.log, Nginx/Apache access & error logs, and custom application logs.
- **FR-1.3**: Implement local bounded buffer with persistent checkpoints on disk to prevent event loss during receiver outages.
- **FR-1.4**: Automatic retry with exponential backoff and duplicate-resistant batch transmission.
- **FR-1.5**: Support token-based secure enrollment, heartbeat reporting, and remote revocation.

### FR-2: Secure Receiver API
- **FR-2.1**: FastAPI receiver providing TLS-protected endpoints for forwarder enrollment, heartbeat, and batch event ingestion.
- **FR-2.2**: Strict schema validation, request size limiting, rate limiting, and deduplication by event content hash and forwarder event IDs.
- **FR-2.3**: Real-time broadcast of ingested telemetry over WebSockets to live SOC dashboard subscribers.

### FR-3: Ingestion Pipeline & Event Store
- **FR-3.1**: Normalize raw telemetry into a unified CyberShark event schema (`event_id`, `event_time`, `ingest_time`, `source`, `source_type`, `host`, `user`, `source_ip`, `destination_ip`, `severity`, `event_type`, `raw_log`, `metadata`).
- **FR-3.2**: In-process indexed event store with inverted indexes for fast filtering by host, user, IP, severity, event type, and bounded time ranges. OpenSearch adapter support for large-scale deployments.
- **FR-3.3**: Compute SHA-256 cryptographic hashes for every normalized event to guarantee tamper-evident audit trails.

### FR-4: Natural-Language Search Engine
- **FR-4.1**: Parse free-form natural language queries (e.g., *"Show failed logins from web-server-01 in the last 30 minutes"*).
- **FR-4.2**: Extract query intents, temporal windows, and entity filters into a validated, typed Structured Query Plan.
- **FR-4.3**: Enforce strict query boundaries (prevent arbitrary code execution, SQL injection, or unbounded searches).
- **FR-4.4**: Ground search explanations exclusively in returned indexed evidence; return honest zero-result messages when no logs match.

### FR-5: Deterministic Detection & Correlation
- **FR-5.1**: Evaluate deterministic rules against incoming events:
  - Brute Force Authentication (threshold failures within sliding time window).
  - Suspicious Post-Failure Success (failed logins followed immediately by successful authentication from the same IP).
  - Suspicious Process Execution (e.g., encoded PowerShell, privilege inspection tools).
  - Horizontal/Vertical Port Scanning anomalies.
- **FR-5.2**: Generate evidence-linked alerts containing MITRE ATT&CK tactic/technique mappings.

### FR-6: AI SOC Analyst & Adaptive Evidence Acquisition
- **FR-6.1**: Assist triage by evaluating evidence context and assigning assessment labels: `BENIGN`, `SUSPICIOUS`, `MALICIOUS`, `UNCERTAIN`.
- **FR-6.2**: Calculate multi-dimensional trust scores: source authenticity, cryptographic integrity, freshness, completeness, cross-source agreement.
- **FR-6.3**: Formulate targeted follow-up queries to gather missing context (parent process, maintenance window, user group).

### FR-7: Policy-Governed SOAR Automation
- **FR-7.1**: Provide automated playbooks with simulation ("dry-run"), blast-radius impact analysis, and mandatory human approval gates for critical actions (`ISOLATE_ENDPOINT`, `REVOKE_USER_SESSION`, `BLOCK_IP_FIREWALL`).
- **FR-7.2**: Verify execution post-action and log an immutable SHA-256 signed audit entry.

---

## 4. Non-Functional Requirements (NFR)

- **NFR-1 (Reliability & Zero Silent Loss)**: Buffering on forwarder handles up to 10,000 offline events without data loss; dropped events trigger loss counters.
- **NFR-2 (Performance & Scalability)**: Ingestion latency < 50ms per batch; search response time < 500ms for typical time-bounded queries over 100,000 events.
- **NFR-3 (Security & Least Privilege)**: Passwords hashed with Argon2id / bcrypt; bearer JWT token authentication with server-side revocation tracking; CORS and CSRF protections.
- **NFR-4 (Explainability & Grounding)**: 0% hallucinations allowed in production security evidence citations; all cited IDs must exist in the event repository.
- **NFR-5 (Portability & Modularity)**: Pure Python backend (3.11–3.13) without proprietary cloud locks; runs natively on Windows/Linux or in Docker Compose.
