# CyberShark Defense AI — Feature Gap Report (Priority 1, Step 2)

**Audit Date:** 2026-11-25  
**Scope:** Gap closure required to achieve comprehensive baseline parity across all 50 operational categories before finalizing Priority 2 innovation.

## Remaining Baseline Gaps Identified (To Implement in Dependency Order)

1. **`FEAT-24` (API Credentials / Service Tokens):** Need `ApiKeyModel` + `/api/v1/auth/api-keys` (create, list, revoke, scope enforcement) to authenticate HEC and external integrations without sharing user JWTs.
2. **`FEAT-02` & `FEAT-03` (HEC & Syslog Ingestion):** Need `POST /api/v1/ingest/hec` (API-key authenticated batch JSON ingestion) and `POST /api/v1/ingest/syslog` (RFC 5424 / RFC 3164 syslog parser & ingestion).
3. **`FEAT-09` & `FEAT-10` (Search History & Scheduled Search-Based Alerts):** Need `SearchHistoryModel` + `GET /api/v1/search/history` and `POST /api/v1/search/run-scheduled` (executes `SavedSearchModel` queries with `alertOnMatch=True` and generates `AlertModel` findings).
4. **`FEAT-12` & `FEAT-13` (Risk-Based Detection / Entity Risk Scoring & UEBA):** Need `GET /api/v1/detection-engine/entity-risk` (aggregates alert & incident risk per asset/entity) and `POST /api/v1/detection-engine/ueba/analyze` (behavioral unseen-IP / off-hours logon anomaly detection).
5. **`FEAT-16` (Security Configuration Assessment - SCA):** Need `POST /api/v1/assets/{asset_id}/sca` (evaluates CIS/hardening baseline checks against asset telemetry & open ports/services).
6. **`FEAT-18` (Incident Alert Grouping):** Need `POST /api/v1/incidents/group-alerts` (groups correlated alerts into an incident with merged evidence, MITRE techniques, and assets).
7. **`FEAT-20` (Playbook Designer & Execution Engine):** Need `POST /api/v1/soar/playbooks` and `POST /api/v1/soar/playbooks/{playbook_id}/execute` (conditional/sequential/parallel step execution with approval gates and audit logging).
8. **`FEAT-23` (Data Retention & Archiving):** Need `POST /api/v1/system-health/retention/enforce` (archives aged events beyond `retentionDays` into `./archives/` with SHA-256 manifest).
