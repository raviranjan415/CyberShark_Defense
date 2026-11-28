# CyberShark Defense — Implementation Plan

## 1. Roadmap & Phased Execution

### Phase 1: Core SIEM & Real Telemetry Pipeline (Current Milestone)
1. **Python Backend Architecture**: Set up FastAPI structure under `backend/`, with configuration, logging, database models, and API routers.
2. **Database Engine**: SQLAlchemy models for users, assets, forwarders, alerts, incidents, evidence, SOAR actions, and audit logs. Seed with authentic security operations baseline.
3. **Event Store & Indexer**: High-performance in-memory indexed event store with inverted indexes on host, user, IP, severity, event type, and timestamps.
4. **FastAPI Receiver Endpoints**: `/api/v1/forwarders/enroll`, `/api/v1/forwarders/heartbeat`, `/api/v1/forwarders/{id}/events`, and WebSocket `/ws` for live event broadcasting.
5. **Real Python Forwarder**: Implement `cybershark_forwarder/` agent with real OS telemetry collection (Windows/Linux/Apps), local bounded buffering with checkpointing, backoff retry, and secure batch delivery.
6. **Verification & Automated Tests**: Comprehensive pytest suite verifying enrollment, offline buffer resiliency, event persistence, and WebSocket dispatch.

### Phase 2: Connectors, Structured Search & Detection Engine
1. **Connectors Interface & Health**: Real connector management for Windows Event Logs, Syslog, Web Servers (Nginx/Apache), and Wazuh/EDR.
2. **Deterministic Detection Engine**: Implement correlation rules for brute-force logins, suspicious post-failure logins, suspicious PowerShell execution, and port scans.
3. **Natural-Language Search Planner**: AST query parsing, entity extraction, boundary validation, and grounded evidence execution.
4. **AI SOC Analyst**: Evidence filtering with multi-dimensional trust scoring and structured triage reporting.

### Phase 3: SOAR Automation, Governance & Deployment
1. **Policy-Governed SOAR**: Playbook definitions, dry-run simulation, blast-radius calculation, human approval queue, action execution, and outcome verification.
2. **Cryptographic Provenance**: SHA-256 evidence integrity hashing and tamper-evident audit logging.
3. **Docker Compose & NGINX**: Production containerization and load-balancing setup.
4. **End-to-End Validation**: Execute full acceptance test demonstrating real telemetry collection to incident investigation.
