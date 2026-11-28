# CyberShark Defense — REST API Specification (`/api/v1`)

All endpoints use JSON payloads and return structured responses with standard HTTP status codes (`200 OK`, `201 Created`, `400 Bad Request`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `422 Unprocessable Entity`, `500 Internal Error`).

---

## 1. Authentication & Identity (`/api/v1/auth`)

| Method | Endpoint | Description | Request Body | Response |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/auth/login` | Authenticate analyst with email & password | `{ "email": "...", "password": "..." }` | `AuthSession` with JWT bearer token |
| `POST` | `/auth/register` | Register new analyst account | `{ "name": "...", "email": "...", "password": "...", "department": "..." }` | `AuthSession` |
| `GET` | `/auth/me` | Fetch active authenticated session details | None | `User` profile & permissions |
| `POST` | `/auth/logout` | Revoke active session token | None | `{ "success": true }` |
| `POST` | `/auth/forgot-password` | Request password reset token | `{ "email": "..." }` | `{ "success": true, "message": "..." }` |

---

## 2. Forwarders & Telemetry Ingestion (`/api/v1/forwarders`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/forwarders/enroll` | Token | Enroll new endpoint agent using enrollment token; issues unique forwarder ID and secret key. |
| `POST` | `/forwarders/heartbeat` | Bearer | Report host health (CPU, RAM, disk, buffer queue depth, loss counters). |
| `POST` | `/forwarders/{id}/events` | Bearer | Ingest batch of normalized or raw security events (max 500 per batch). |
| `GET` | `/forwarders` | JWT (Admin) | List all registered forwarders with connection status, EPS, and version. |
| `GET` | `/forwarders/{id}/health` | JWT | Get telemetry diagnostics for a specific forwarder. |
| `GET` | `/forwarders/{id}/config` | Bearer | Fetch latest dynamic collection rules/paths for the forwarder. |
| `POST` | `/forwarders/{id}/revoke` | JWT (Admin) | Immediately revoke forwarder credentials and terminate ingestion. |

---

## 3. Events & Logs (`/api/v1/events`)

| Method | Endpoint | Query Parameters | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/events` | `query`, `severity`, `source`, `host`, `user`, `timeRange`, `page`, `limit` | Paginated structured search across indexed security events. |
| `GET` | `/events/{id}` | None | Retrieve complete event details, raw payload, and SHA-256 evidence hash. |

---

## 4. Detections & Incidents (`/api/v1`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/detections` or `/alerts` | List deterministic rule-based alerts with MITRE ATT&CK tactic/technique links. |
| `GET` | `/alerts/{id}` | Get specific alert with supporting event citations and confidence scores. |
| `GET` | `/incidents` | List correlated security incidents with status (`ACTIVE`, `TRIAGE`, `CONTAINMENT`, etc.). |
| `GET` | `/incidents/{id}` | Get incident details including chronological timeline and affected assets. |
| `PATCH` | `/incidents/{id}/status` | Update incident status (`ACTIVE`, `CONTAINMENT`, `CLOSED`). |

---

## 5. Assets & Intelligence (`/api/v1`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/assets` | Asset inventory (servers, workstations, firewalls) with trust/risk scores. |
| `GET` | `/assets/{id}` | Specific asset with open ports, active services, vulnerabilities, and incident history. |
| `GET` | `/vulnerabilities` | Discovered CVEs with CVSS scores, remediation plans, and affected assets. |
| `GET` | `/threat-intelligence` | Threat indicators (IOCs: IPs, domains, hashes) and actor attribution. |
| `GET` | `/evidence` | Forensic evidence records with SHA-256 hashes and multi-dimensional trust dimensions. |
| `GET` | `/evidence/graph` | Graph data (nodes and links) connecting assets, users, IPs, evidence, and incidents. |

---

## 6. AI & Natural-Language Search (`/api/v1/ai`)

| Method | Endpoint | Request Body | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/ai/search` | `{ "query": "string" }` | Convert English question into validated query plan, execute search, and return grounded results. |
| `POST` | `/ai/investigate` | `{ "query": "string" }` | Multi-step investigation report assessing evidence with explicit confidence and uncertainties. |

---

## 7. Policy-Governed SOAR (`/api/v1/soar` & `/api/v1/policies`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/soar/actions` | List SOAR action requests (e.g., `ISOLATE_ENDPOINT`, `REVOKE_USER_SESSION`) with blast radius. |
| `POST` | `/soar/actions/{id}/approve` | Approve containment action with mandatory analyst authentication and signature. |
| `POST` | `/soar/actions/{id}/reject` | Reject action with justification. |
| `GET` | `/soar/playbooks` | Automated response playbooks with precondition checks and rollback steps. |
| `GET` | `/policies` | Policy lab rules controlling allowed and forbidden actions. |
| `POST` | `/policies/simulate/{scenarioId}` | Run non-disruptive dry-run simulation of a policy scenario. |

---

## 8. Connectors, Metrics & System Health (`/api/v1`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/connectors` | List telemetry connector health (EPS, lag, received/processed/failed counters). |
| `GET` | `/dashboard/metrics` | High-level SOC metrics (total events, open incidents, critical alerts, monitored assets). |
| `GET` | `/audit` | Cryptographic audit log entries with SHA-256 verification status. |
| `GET` | `/reports` | Executive and technical security posture reports. |
| `GET` | `/health` | Liveness probe returning `{ "status": "ok", "version": "1.0.0" }`. |
| `GET` | `/ready` | Readiness probe verifying database and event store health. |
