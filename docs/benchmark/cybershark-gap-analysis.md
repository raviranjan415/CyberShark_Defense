# CyberShark Defense AI — Gap Analysis & Prioritized Remediation Plan (Phase 3)

**Audit Date:** 2026-11-25  
**Target:** Baseline Parity for Commercial 51–200 Employee Organizations before Phase 10 Innovation.

---

## 1. Executive Summary of Current Parity Status

CyberShark has strong foundational engines (Argon2id Auth, CSQL pipeline, NL search, Sliding-window detection, 12-module DFIR, 12-step SOAR, ATT&CK v15.1, 37-table schema), **but** fails commercial production readiness on **P0 security/access-control gaps** and **P1 operational SIEM baselines**:

- **P0 (Critical Security / Data Integrity Blockers):** 5 blockers
- **P1 (Required Baseline SIEM/SOC Missing or Mock):** 9 gaps
- **P2 (Important Operational Capabilities):** 6 gaps
- **P3 (Advanced / Optional Capabilities):** 3 gaps

---

## 2. Prioritized Remediation Plan

### Priority 0 — Critical Security & Integrity Blockers (MUST FIX IMMEDIATELY)
1. **P0-1 (SEC-001/003): Unauthenticated API Surface**: Enforce `Depends(get_current_user)` + granular `require_permission(...)` + `get_current_tenant_id` across `soar.py`, `events.py`, `incidents.py`, `evidence.py`, `audit.py`, `assets.py`, `ai.py`, `threats.py`, `vulnerabilities.py`, `dfir.py` (`/adapters`), `users.py` (`/roles`, `/permissions`), and `reports.py` (`/catalog`).
2. **P0-2 (SEC-002): Forwarder Authentication Bypass**: In `forwarders.py`, mandate `Authorization: Bearer <secretToken>` on `POST /{id}/events` and `POST /heartbeat` (reject missing headers with `401`), and require `MANAGE_FORWARDERS` admin auth on `POST /{id}/revoke`, `GET /{id}/config`, `GET /{id}/health`.
3. **P0-3 (SEC-004): Cross-Tenant Fallback Data Leaks**: Remove `if not ...: fallback to ORG-CYBERSHARK` in `connectors.py` (`get_connectors`) and `detections.py` (`get_alerts`, `get_detection_rules`). Enforce `org_id` filtering in `EventStore.query_events` and `EventStore.get_aggregations`.
4. **P0-4 (SEC-005): Unauthenticated WebSocket `/ws`**: Require JWT token query parameter/header verification on `/ws` handshake and filter broadcasted events by tenant `org_id`.
5. **P0-5 (SEC-006/007): Secret Management & Legacy Hash Removal**: Warn/fail-closed on default static `JWT_SECRET`/`ENROLLMENT_TOKEN` in production or require explicit env config, and remove static-salt SHA-256 fallback in `verify_password` (keeping Argon2id strict).

### Priority 1 — Required Baseline SIEM/SOC Functionality (Phase 4 Core)
6. **P1-1: Real Connector Validation & Ingestion Endpoints**: Replace fake `test_connector_connection` in `connectors.py` with real network/HTTP/Syslog/API reachability checks (TCP socket connect / HTTP probe with SSRF protection) and implement a real authenticated **HTTP Event Collector (`/api/v1/ingest/hec`)** + **Syslog UDP/TCP Receiver** or webhook ingestion endpoint so connectors have real data paths.
7. **P1-2: Database-Backed Threat Intelligence & IOC Lifecycle**: Refactor `threats.py` to query/mutate `ThreatIndicatorModel` in SQLite (CRUD + IOC expiration + confidence + STIX/TAXII JSON bundle import) and wire `DetectionEngine` to check live DB IOCs instead of the hardcoded 2-item list.
8. **P1-3: Scheduled Custom Detection Rule Execution**: Wire `DetectionRuleModel` (`CSQL` / `THRESHOLD` / `SEQUENCE` rules) to actually execute on incoming events or periodic evaluation, with rule versioning, suppression/FP tuning, and `PUT /rules/{id}` RBAC (`MANAGE_RULES`).
9. **P1-4: CSQL Productivity & Search Completeness**: Add `/api/v1/search/fields` (discovered fields & types), `/api/v1/search/cancel` (cancellation token), and query history persistence; ensure CSV export enforces `EXPORT_EVENTS` permission.
10. **P1-5: MFA (TOTP) Enforcement & Enrollment Flow**: Implement real RFC 6238 TOTP MFA setup/verify (`/auth/mfa/setup`, `/auth/mfa/verify`) and enforce `mfaCode` in `/auth/login` when `user.mfa_enabled` is true.
11. **P1-6: Endpoint FIM & Real Host Telemetry Collectors**: Add File Integrity Monitoring (SHA-256 hash watcher) and Windows/Linux system process/port collector support in `cybershark_forwarder/collectors/` so real endpoint telemetry flows without synthetic generators.
12. **P1-7: Durable Event Storage & Retention**: Add SQLite/disk-indexed event persistence or JSONL rotation + retention pruning (`retention_days` enforcement) and backup/restore API/CLI (`POST /api/v1/system-health/backup`, `restore` / script).
13. **P1-8: Playbook Execution Engine**: Make `PlaybookModel` steps executable with conditional branching, retries, timeouts, and execution history logs linked to `SOARActionModel` and `AuditEntryModel`.
14. **P1-9: Remove Synthetic/Mock Fallback Paths in Production**: Ensure `mockStore.ts` / `MOCK_INITIAL_EVENTS` cannot activate in production builds and `telemetry_generator.py` is strictly blocked when `CYBERSHARK_ENV=production`.

### Priority 2 — Important Operational Capabilities
15. **P2-1**: Entity Risk Scoring (RBA) aggregation per asset/user across alerts.
16. **P2-2**: Search-time & ingest-time parser/field extraction management UI+API.
17. **P2-3**: Centralized forwarder config push & policy versioning (`/forwarders/{id}/config`).
18. **P2-4**: Incident grouping / deduplication & SLA breach auto-escalation background check.
19. **P2-5**: SSO (OIDC/SAML) configuration & API key / service token management.
20. **P2-6**: Policy simulation backed by real historical alert/event counts instead of hardcoded `78 -> 24`.
