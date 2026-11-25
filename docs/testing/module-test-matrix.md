# CyberShark Defense AI — Module Test Matrix (Phase 7)

**Verification Date:** 2026-11-25  
**Scope:** Independent module verification across all 23 required SIEM/SOC/DFIR/SOAR subsystems.

| Module | UI Route | Backend Router / Engine | Auth & RBAC Enforced | DB Persistence | Automated Test Evidence | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Authentication & MFA** | `/login`, `/register`, `/forgot-password` | `routers/auth.py`, `deps.py` | Argon2id + JWT + TOTP MFA + Rate Limit | `users`, `sessions`, `trusted_devices`, `login_attempts` | `test_auth_security.py` (8), `test_p1_totp_mfa_lifecycle` | **PASS** |
| **IAM & Organizations** | `/admin`, `/users` | `routers/users.py`, `organizations.py` | `MANAGE_USERS`, `MANAGE_ORGANIZATIONS` | `users`, `roles`, `permissions`, `organizations` | `test_iam_rbac_workflows.py` (WF 01–06) | **PASS** |
| **Dashboard & Posture** | `/posture`, `/dashboard` | `routers/posture.py`, `connectors.py` | `get_current_user` + tenant scoped | `assets`, `alerts`, `incidents` | `test_csql_multitenancy.py::test_security_posture_endpoint` | **PASS** |
| **Data Connectors** | `/data-sources` | `routers/connectors.py` | `MANAGE_CONNECTORS` + tenant scoped | `connectors` | `test_p0_zero_cross_tenant_fallback_leak`, `test_p1_connector_real_probe_and_ssrf_guard` | **PASS (External APIs BLOCKED without creds)** |
| **Forwarders & FIM** | `/forwarders` | `routers/forwarders.py`, `cybershark_forwarder/*` | Enrollment token + mandatory `Bearer` secret + `MANAGE_FORWARDERS` | `forwarders` | `test_forwarder.py` (3), `test_receiver.py` (4), `test_p1_fim_collector_detects_create_modify_delete` | **PASS** |
| **Event Ingestion & Storage** | `/logs`, `/live-monitor` | `routers/events.py`, `engine/event_store.py` | `VIEW_EVENTS` + `org_id` isolation | `./data/events.jsonl` + inverted index | `test_search.py`, `test_p0_unauthenticated_endpoints_rejected` | **PASS** |
| **Search & CSQL** | `/search`, `/threat-hunting` | `routers/search.py`, `engine/csql_engine.py` | `SEARCH`, `EXPORT_EVENTS` | `saved_searches` | `test_csql_multitenancy.py`, `test_p1_search_fields_cancel_and_export_rbac` | **PASS** |
| **Natural Language Search** | `/ai-search`, `/ai-analyst` | `routers/ai.py`, `engine/nl_search.py`, `ai_analyst.py` | `BASIC_AI_QUERY` + tenant filter | `EventStore` grounded | `test_search.py`, `test_iam_rbac_workflows.py` (WF 11) | **PASS** |
| **Detection Engine** | `/detections`, `/detection-engineering` | `routers/detections.py`, `engine/detection_engine.py` | `MANAGE_RULES` + tenant scoped | `alerts`, `detection_rules`, `model_feedback` | `test_detection.py` (3), `test_csql_multitenancy.py` | **PASS** |
| **Threat Intelligence** | `/threat-intelligence` | `routers/threats.py` | `get_current_user` + `THREAT_HUNTING` | `threat_indicators` | `test_p1_threat_intel_db_stix_import_and_detection` | **PASS** |
| **Endpoint & Vuln Mgmt** | `/assets`, `/vulnerabilities`, `/assets-vulnerabilities` | `routers/assets.py`, `vulnerabilities.py` | `get_current_user` + tenant scoped | `assets`, `vulnerabilities` | `test_25_step_enterprise_workflow.py`, `test_p0_unauthenticated_endpoints_rejected` | **PASS** |
| **Incidents & Investigations** | `/incidents`, `/investigations` | `routers/incidents.py`, `investigations.py`, `incident_lifecycle.py`, `escalation_engine.py` | `INVESTIGATE_INCIDENTS` + tenant scoped | `incidents`, `investigations`, `escalation_records` | `test_dfir_soar_acceptance.py` (WF B) | **PASS** |
| **Evidence Graph & Forensics** | `/evidence`, `/evidence-graph` | `routers/evidence.py`, `dfir.py`, `mitre.py` | `get_current_user` + `verify_tenant_access` | `evidence_items`, `forensic_jobs`, `forensic_reports`, `evidence_graph_*`, `mitre_*` | `test_dfir_soar_acceptance.py` (WF A, D) | **PASS** |
| **SOAR & Playbooks** | `/soar`, `/playbooks`, `/policy-lab` | `routers/soar.py`, `engine/soar_engine.py` | `SOAR_APPROVE_ACTION` / `MANAGE_POLICIES` | `soar_actions`, `playbooks` | `test_soar.py` (2), `test_dfir_soar_acceptance.py` (WF C) | **PASS** |
| **Audit, Reports, System Health** | `/audit`, `/reports`, `/system-health` | `routers/audit.py`, `reports.py`, `system_health.py` | `VIEW_AUDIT`, `SUPER_ADMIN` (backup/restore) | `audit_entries`, `report_records`, `./backups/` | `test_p1_system_backup_and_restore`, `test_p0_unauthenticated_endpoints_rejected` | **PASS** |
| **Real-Time WebSocket** | `/live-monitor` | `backend/main.py` (`/ws`), `socketService.ts` | JWT token required on handshake + `org_id` scoped | N/A | `test_p0_websocket_requires_jwt_auth` | **PASS** |
