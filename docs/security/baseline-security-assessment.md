# CyberShark Defense AI — Baseline Security Assessment (Phase 6 Pre-Remediation)

**Assessment Date:** 2026-11-25  
**Frameworks:** OWASP Top 10:2025, OWASP API Security Top 10:2023  
**Purpose:** Record pre-remediation security posture before Phase 4 hardening and Phase 9 Release Gate.

---

## 1. Control Verification Matrix (Pre-Remediation Baseline)

| Control Area | Current Implementation | Status | Risk Level | Remediation Target |
| :--- | :--- | :--- | :--- | :--- |
| **Password Hashing** | Argon2id (`time_cost=2, memory_cost=65536, parallelism=1`) in `deps.py` | **PASS** (except legacy SHA-256 fallback) | Medium | Remove static-salt SHA-256 fallback |
| **Brute-Force Rate Limiting** | IP lockout after 5 failures / 15m + per-account `locked_until` | **PASS** | Low | Keep & verify |
| **JWT & Session Revocation** | HS256 JWT + DB `SessionModel.is_revoked` + `password_changed_at` check | **PARTIAL** | High | Remove hardcoded `JWT_SECRET` fallback warning/risk |
| **MFA (TOTP)** | `mfa_enabled`, `mfa_secret` DB columns exist; not enforced in `login()` | **MISSING** | High | Implement TOTP setup/verify & enforce on login |
| **API Authentication Coverage** | 47/130 OpenAPI routes are `[PUBLIC]`, including `soar/actions/*/approve`, `events/*`, `incidents/*`, `evidence/*`, `audit/*`, `forwarders/*/revoke` | **FAIL** | **CRITICAL (P0)** | Lock down all non-public endpoints with `get_current_user` |
| **Forwarder Auth** | `POST /forwarders/{id}/events` skips auth when `Authorization` header omitted | **FAIL** | **CRITICAL (P0)** | Enforce mandatory `Bearer` token on events & heartbeat |
| **WebSocket Auth** | `/ws` accepts unauthenticated clients and broadcasts globally | **FAIL** | **CRITICAL (P0)** | Require JWT token on `/ws` handshake & scope by `org_id` |
| **RBAC Enforcement** | `users.py` enforces `MANAGE_USERS`; `detections.py`, `soar.py`, `incidents.py`, `connectors.py` miss `require_permission` checks | **FAIL** | **CRITICAL (P0)** | Enforce `require_permission` on all mutating/sensitive routes |
| **Tenant Isolation** | `connectors.py` & `detections.py` fall back to `ORG-CYBERSHARK`; `EventStore` `/events` unfiltered | **FAIL** | **CRITICAL (P0)** | Remove fallback; enforce strict `org_id` isolation everywhere |
| **Security Headers** | `X-Content-Type-Options`, `X-Frame-Options`, `HSTS`, `Referrer-Policy`, `Permissions-Policy` in `main.py` | **PASS** | Low | Keep & verify |
| **SQL Injection** | SQLAlchemy ORM parameterized queries across routers | **PASS** | Low | Keep |
| **SSRF / Payload Size** | `MAX_BATCH_SIZE=500`, `MAX_EVENT_PAYLOAD_BYTES=5MB`; `connectors/test-connection` needs SSRF guard | **PARTIAL** | Medium | Add URL/host validation & timeout on connector test |
| **Audit Logging** | Immutable SHA-256 hash-chained `AuditEntryModel`; `/audit` endpoint unauthenticated | **PARTIAL** | High | Require `VIEW_AUDIT` permission on `/audit` |

---

## 2. Gate Decision (Pre-Remediation)

**BLOCKED FOR PRODUCTION / INNOVATION.**  
Critical P0 findings `SEC-001` through `SEC-005` MUST be fixed and verified by negative security tests before Phase 9 Release Gate can pass.
