# CyberShark Defense AI — Enterprise SIEM/SOC Capability Matrix

This matrix honestly classifies CyberShark Defense AI capabilities relative to Splunk Enterprise Security, Microsoft Sentinel, IBM QRadar, Wazuh, and Elastic Security.

| Category | Capability | Status | CyberShark Implementation |
|---|---|---|---|
| **SIEM Core** | Log collection & file tailing | **Implemented** | `cybershark_forwarder/` (`FileTailerCollector`, native `wevtapi.dll` `WindowsEventLogCollector`, pure-Python `LinuxSystemCollector`) |
| **SIEM Core** | Event normalization & SHA-256 integrity | **Implemented** | `backend/engine/event_store.py` (`hashSha256`, `sourceType` provenance, `ingestionTimestamp`) |
| **SIEM Core** | Formal search language (CSQL) | **Implemented** | `backend/engine/csql_engine.py` (lexer/AST, boolean logic, `stats`, `sort`, tenant isolation) |
| **SIEM Core** | Natural-language to CSQL search | **Implemented** | `backend/engine/nl_search.py` (schema-grounded translation, zero hallucination) |
| **SIEM Core** | Risk-Based Alerting (RBA) & UEBA | **Implemented** | `backend/api/routers/assets.py`, `backend/engine/detection_engine.py` |
| **SIEM Core** | Dead-letter ingestion quarantine | **Implemented** | `EventStore.quarantine_event()`, `GET /api/v1/events/quarantine` |
| **SOC Operations** | Alert triage, incidents, case notes, SLA | **Implemented** | `backend/api/routers/incidents.py`, `investigations.py`, `evidence.py` |
| **SOC Operations** | Signed forensic / executive reports | **Implemented** | `backend/api/routers/reports.py` (PDF & JSON export) |
| **Detection Eng.** | Rule management, backtesting, suppression | **Implemented** | `backend/api/routers/detections.py` (precision/recall backtesting, allowlisting, feedback) |
| **Threat Intel** | IOC management & STIX import | **Implemented** | `backend/api/routers/threats.py` |
| **Threat Intel** | Automated TAXII 2.1 polling scheduler | **Partially Implemented** | Manual STIX/IOC ingestion supported; continuous external TAXII polling requires admin-configured external feed credentials |
| **SOAR** | Playbooks, approval gates, rollback, audit | **Implemented** | `backend/api/routers/soar.py` (human-in-the-loop approval + immutable `AuditEntryModel`) |
| **Frameworks** | MITRE ATT&CK & OWASP mapping | **Implemented** | `backend/api/routers/mitre.py`, `posture.py` (DB-derived tactic/technique coverage) |
| **DFIR** | Modular DFIR job orchestrator | **Implemented** | `backend/api/routers/dfir.py`, `backend/dfir/orchestrator.py` |
| **Deployment** | Multi-tenant RBAC, Argon2id, TOTP MFA, WS | **Implemented** | `backend/api/routers/auth.py`, `users.py`, `organizations.py`, `backend/main.py` |
| **Integrations** | External SIEM/EDR/Cloud vendor APIs | **Partially Implemented** | Framework & SSRF-guarded probe in `connectors.py`; live vendor sync requires customer-supplied credentials |
| **Scale** | Distributed multi-node Kafka/ClickHouse cluster | **Planned / Unsupported** | Current release targets single-node / mid-size deployments (SQLite/PostgreSQL + in-memory indexed `EventStore`) |
