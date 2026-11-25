# CyberShark Defense AI — Current API Inventory (Phase 1)

**Audit Date:** 2026-11-25  
**Source:** Live OpenAPI schema inspection (`app.openapi()["paths"]`) — **130 registered paths** across 22 FastAPI routers + WebSocket `/ws`.

---

## 1. Authentication & Security Posture Summary of API Surface

- **Protected (`[AUTH]` via `get_current_user` / `require_permission`):** ~83 routes (`auth/me`, `users/*`, `search/execute`, `dfir/jobs/*`, `mitre/coverage`, `organizations/*`, `system-health/*`, `reports/generate`, `investigations/*`).
- **Unauthenticated (`[PUBLIC]`):** ~47 routes, including **critical operational/mutating endpoints** that MUST be authenticated and RBAC-protected:
  - `GET /api/v1/soar/actions`
  - `POST /api/v1/soar/actions/{action_id}/approve`
  - `POST /api/v1/soar/actions/{action_id}/reject`
  - `POST /api/v1/soar/actions/{action_id}/rollback`
  - `GET /api/v1/soar/playbooks`, `GET /api/v1/policies`, `POST /api/v1/policies/simulate/{scenario_id}`
  - `GET /api/v1/events`, `GET /api/v1/events/{event_id}`, `GET /api/v1/events/stats`, `GET /api/v1/events/aggregations`, `POST /api/v1/events/ingest`
  - `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, `PATCH /api/v1/incidents/{incident_id}/status`, `POST /api/v1/incidents/{incident_id}/tasks`
  - `GET /api/v1/evidence`, `GET /api/v1/evidence/{evidence_id}`, `GET /api/v1/evidence/graph`
  - `GET /api/v1/assets`, `GET /api/v1/assets/{asset_id}`
  - `GET /api/v1/audit`, `GET /api/v1/audit/verify`
  - `POST /api/v1/ai/investigate`, `POST /api/v1/ai/search`
  - `GET /api/v1/threats`, `GET /api/v1/threats/{threat_id}`, `GET /api/v1/threat-intelligence`, `GET /api/v1/threat-intelligence/{threat_id}`
  - `GET /api/v1/vulnerabilities`, `GET /api/v1/vulnerabilities/{vuln_id}`
  - `POST /api/v1/connectors/test-connection`
  - `POST /api/v1/forwarders/{forwarder_id}/revoke`, `GET /api/v1/forwarders/{forwarder_id}/health`, `GET /api/v1/forwarders/{forwarder_id}/config`
  - `POST /api/v1/forwarders/{forwarder_id}/events` (conditionally skips auth if `Authorization` header is omitted!)
  - `POST /api/v1/forwarders/heartbeat` (no auth token check)
  - `GET /api/v1/dfir/adapters`
  - `GET /api/v1/roles`, `GET /api/v1/permissions`, `GET /api/v1/reports/catalog`, `POST /api/v1/search/validate`
  - `WS /ws` (WebSocket stream has zero JWT authentication)

---

## 2. Router-by-Router Endpoint Breakdown

| Router File | Prefix | Endpoint Count | Auth Coverage | Key Defects Identified |
| :--- | :--- | :--- | :--- | :--- |
| `auth.py` | `/auth` | 11 | Appropriate (login/register public; sessions/me protected) | `register` allows self-signup as `L1_ANALYST` without org verification. |
| `users.py` | `/users`, `/roles`, `/permissions` | 13 | User routes `[AUTH]` (`MANAGE_USERS`); `/roles` & `/permissions` `[PUBLIC]` | `/roles` & `/permissions` should require authentication. |
| `organizations.py` | `/organizations` | 3 | `[AUTH]` | Enforces `SUPER_ADMIN` / tenant checks. |
| `events.py` | `/events` | 5 | **0% (`[PUBLIC]`)** | **P0:** Unauthenticated event read & arbitrary event ingestion; no tenant filtering. |
| `search.py` | `/search` | 7 | 6 `[AUTH]`, 1 `[PUBLIC]` (`/validate`) | Missing query cancellation and `/search/fields` autocomplete schema endpoint. |
| `detections.py` | `/detections`, `/alerts`, `/detection-engine` | 10 | `[AUTH]` | **P0:** `get_alerts` & `get_detection_rules` fall back to `ORG-CYBERSHARK` if empty; `PUT /rules/{id}` lacks RBAC `MANAGE_RULES`. |
| `connectors.py` | `/connectors`, `/dashboard/metrics` | 5 | 4 `[AUTH]`, 1 `[PUBLIC]` (`test-connection`) | **P0:** Cross-tenant fallback to `ORG-CYBERSHARK`; **P1:** `test-connection` is fake/hardcoded. |
| `forwarders.py` | `/forwarders` | 10 | 2 `[AUTH]`, 8 `[PUBLIC]` | **P0:** `/{id}/events` skips auth if `Authorization` omitted; `/{id}/revoke` is `[PUBLIC]`! |
| `threats.py` | `/threats`, `/threat-intelligence` | 4 | **0% (`[PUBLIC]`)** | **P1:** Ignores `ThreatIndicatorModel` DB table; serves 2 hardcoded dicts; no CRUD/STIX import. |
| `vulnerabilities.py` | `/vulnerabilities` | 2 | **0% (`[PUBLIC]`)** | Unauthenticated; check tenant isolation. |
| `assets.py` | `/assets` | 5 | `POST/PATCH/DELETE [AUTH]`, `GET [PUBLIC]` | `GET /assets` & `GET /assets/{id}` leak asset inventory publicly. |
| `incidents.py` | `/incidents` | 9 | 5 `[AUTH]`, 4 `[PUBLIC]` | **P0:** `GET`, `PATCH /status`, `POST /tasks` are `[PUBLIC]`. |
| `investigations.py` | `/investigations` | 6 | `[AUTH]` | Properly gated. |
| `evidence.py` | `/evidence` | 10 | 7 `[AUTH]`, 3 `[PUBLIC]` | **P0:** `GET /evidence`, `GET /{id}`, `GET /graph` are `[PUBLIC]`. |
| `dfir.py` | `/dfir` | 13 | 12 `[AUTH]`, 1 `[PUBLIC]` (`/adapters`) | Well-structured; `/adapters` should require auth. |
| `mitre.py` | `/mitre` | 5 | 4 `[AUTH]`, 1 `[PUBLIC]` (`/techniques`) | `/techniques` catalog is public reference data. |
| `soar.py` | `/soar`, `/policies` | 7 | 1 `[AUTH]`, **6 `[PUBLIC]`** | **P0:** `approve`, `reject`, `rollback`, `actions` are all `[PUBLIC]`! |
| `ai.py` | `/ai` | 2 | **0% (`[PUBLIC]`)** | **P0:** AI investigation & search lack auth and tenant scoping. |
| `audit.py` | `/audit` | 2 | **0% (`[PUBLIC]`)** | **P0:** Audit logs & hash verification exposed publicly. |
| `reports.py` | `/reports` | 4 | 3 `[AUTH]`, 1 `[PUBLIC]` (`/catalog`) | `/generate` & `/download` are `[AUTH]`. |
| `posture.py` | `/posture` | 2 | `[AUTH]` | Properly gated. |
| `system_health.py` | `/system-health` | 3 | `[AUTH]` | Properly gated. |
