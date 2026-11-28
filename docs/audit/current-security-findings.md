# CyberShark Defense AI — Current Security Findings (Phase 1)

**Audit Date:** 2026-11-25  
**Standards:** OWASP Top 10:2025, OWASP API Security Top 10:2023

---

## 1. Critical (P0) Security Findings

| ID | Category | Location | Finding Description | Exploitation Impact |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-001** | Broken Access Control (API1/API5) | `backend/api/routers/soar.py` | `GET /soar/actions`, `POST /soar/actions/{id}/approve`, `reject`, `rollback`, `GET /policies`, `POST /policies/simulate` have **no authentication** (`Depends(get_current_user)` missing) and no RBAC (`SOAR_APPROVE_ACTION` / `SOAR_EXECUTE_ACTION`). | Any unauthenticated caller on the network can approve or rollback host isolation and containment actions. |
| **SEC-002** | Broken Access Control (API1) | `backend/api/routers/forwarders.py` | `POST /forwarders/{id}/events` only checks the `Bearer` token `if authorization:` is present (omitting the header bypasses auth!). `POST /forwarders/{id}/revoke`, `GET /{id}/config`, `GET /{id}/health`, and `POST /heartbeat` are also unauthenticated. | Unauthenticated attackers can inject arbitrary spoofed security events or revoke active enterprise forwarders (DoS). |
| **SEC-003** | Broken Access Control (API1) | `backend/api/routers/events.py`, `incidents.py`, `evidence.py`, `audit.py`, `assets.py`, `ai.py`, `threats.py`, `vulnerabilities.py` | Over 25 sensitive read/write endpoints (`GET /events`, `POST /events/ingest`, `GET /incidents`, `PATCH /incidents/{id}/status`, `POST /incidents/{id}/tasks`, `GET /evidence`, `GET /evidence/graph`, `GET /audit`, `POST /ai/investigate`) have **zero authentication**. | Complete unauthenticated disclosure of security logs, incidents, forensic evidence, asset inventory, and audit trails; unauthorized incident state tampering. |
| **SEC-004** | Cross-Tenant Data Leak (API1) | `backend/api/routers/connectors.py`, `detections.py` | `get_connectors`, `get_alerts`, and `get_detection_rules` fall back to querying `ORG-CYBERSHARK` whenever the authenticated tenant has 0 records. | Multi-tenant isolation breach: a newly onboarded tenant (`ORG-TENANT2`) sees `ORG-CYBERSHARK` connectors, alerts, and detection rules. |
| **SEC-005** | Unauthenticated WebSocket | `backend/main.py` (`@app.websocket("/ws")`) | WebSocket `/ws` accepts any connection without validating a JWT token or tenant scope and broadcasts all `new_event` and `audit` messages globally. | Any unauthenticated client can eavesdrop on real-time security telemetry and audit events across all tenants. |

---

## 2. High (P1) Security Findings

| ID | Category | Location | Finding Description |
| :--- | :--- | :--- | :--- |
| **SEC-006** | Hardcoded Secret Fallbacks | `backend/config.py`, `cybershark_forwarder/forwarder.py` | `JWT_SECRET` defaults to `"CyberShark-SOC-SuperSecretKey-2026-ProductionSafe"` and `ENROLLMENT_TOKEN` defaults to `"CYBERSHARK-ENROLL-SECRET-2026"`. If deployed without overriding env vars, anyone reading source/config can forge admin JWTs and enroll rogue forwarders. |
| **SEC-007** | Legacy Hash Fallback | `backend/api/deps.py` (`verify_password` lines 89-93) | On Argon2 exception, `verify_password` falls back to static unsalted/fixed-salt SHA-256 (`"CyberSharkSalt2026"`). |
| **SEC-008** | Missing RBAC on Mutating Routes | `backend/api/routers/detections.py`, `connectors.py`, `incidents.py` | Several mutating routes check `get_current_user` or `get_current_tenant_id` without checking granular `require_permission("MANAGE_RULES")` / `require_permission("MANAGE_CONNECTORS")`, allowing low-privilege `EMPLOYEE` or `AUDITOR` tokens to mutate rules or connectors. |
| **SEC-009** | Missing Security Controls | `backend/api/routers/auth.py` | MFA (`mfa_enabled`, `mfa_secret`) columns exist in `UserModel`, and `mfaCode` exists in `LoginRequest`, but TOTP verification is not enforced in `login()`. Also `/auth/register` allows open self-registration as `L1_ANALYST`. |
| **SEC-010** | EventStore Tenant Scoping | `backend/engine/event_store.py`, `routers/events.py` | `EventStore.query_events` does not filter by `org_id` on `/api/v1/events` calls. |
