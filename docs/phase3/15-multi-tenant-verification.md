# CyberShark Defense — Multi-Tenant MSSP Isolation & Access Matrix Verification

## 1. Tenant Segregation Architecture
Every tenant-scoped domain model carries an indexed `org_id` boundary validated server-side via `get_current_tenant_id` and `verify_tenant_access(resource.org_id, tenant_id)` in `backend/api/deps.py`:
- Organizations, Users, Role Policies, Temporary Access Grants
- Enrolled Forwarders, Enrollment Tokens, Assets, Telemetry Connectors
- Indexed Events (`EventStore` `_indexes["org_id"]`, OpenSearch query filters, CSQL `org_id` enforcement)
- Alerts, Incidents, Investigations, DFIR Vault Artifacts (`data/evidence_vault/{org_id}/`), Audit Logs (`sha256` per-org chaining)
- AI Provider Configs (`ai_provider_configs`), Evaluation Samples, Chat Channels & Messages, Playbooks & SOAR Emergency Stops, Reports

## 2. Empirical Negative & Cross-Tenant Isolation Evidence
Verified across `tests/test_phase3_verification_and_optimization.py::test_phase3_observability_backup_rehearsal_and_multitenancy`, `tests/test_csql_multitenancy.py`, `tests/test_rbac_and_lockout.py`, and `tests/test_stage6a_inventory_reports_and_chat.py`:
1. **Cross-Tenant Org A vs. Org B Check (`test_phase3_observability_backup_rehearsal_and_multitenancy`):**
   - Created isolated `ORG-P3-*` (`ORG_ADMIN` account) alongside `ORG-CYBERSHARK` (`CSDSADMIN_1011`).
   - Org B received `[]` / only `ORG-P3-*` records on `/api/v1/forwarders` and `/api/v1/assets`, and received **`HTTP 403`** on `/api/v1/system-health/backups`.
   - Zero cross-tenant leakage in CSQL search results, evidence downloads, AI triage queues, or collaboration channels (`403` confirmed).
2. **Privilege Escalation & Ordinary Employee Boundary:**
   - Created `EMPLOYEE` user; confirmed **`HTTP 403`** on `/api/v1/audit`, `/api/v1/system-health/diagnostic-bundle`, and `/api/v1/soar/emergency-stop`.
   - Confirmed `L1_ANALYST` cannot execute L2-gated AI inventory reports (`403`), manage forwarder monitors (`403`), or approve SOAR containment (`403`).
   - Confirmed ordinary `ORG_ADMIN` cannot access other tenant secrets (`verify_tenant_access`) or cross-org backups (`403` on `/system-health/backups` requiring `SUPER_ADMIN`/`AUDITOR`).

## 3. Fair Scheduling & Noisy-Neighbor Status (Honest Assessment)
- **VERIFIED:** Functional data isolation, per-tenant query scoping, Vault directory isolation, and `AIUsageMetricModel` per-tenant token/cost logging.
- **PARTIAL:** Tenant-specific rate throttling exists at the API client/gateway tier (`CYBERSHARK_API_RATE_LIMIT_PER_MIN`, `CYBERSHARK_MCP_RPM`) and per-query CSQL limits, whereas weighted fair-share ingestion scheduler queues separating noisy `ORG-A` EPS bursts from `ORG-B` on shared single-node queues remain a Phase 3 Cluster / Redis Streams multi-worker target.
