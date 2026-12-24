# CyberShark Defense — API & Read-Only MCP Documentation

## 1. REST API Overview (`/api/v1`)
All endpoints return `X-Request-ID` & `X-Trace-ID` correlation headers, support `Content-Encoding: gzip` bounded decompression on ingress, and enforce Argon2id JWT bearer authentication (`POST /api/v1/auth/login`, `/refresh`, `/logout`) + RBAC + tenant boundaries (`org_id`).

### Key Endpoint Families
- **Health, DR & Telemetry:** `GET /health`, `GET /ready`, `GET /metrics` (Prometheus text), `GET /api/v1/system-health`, `/backups`, `POST /backup`, `POST /restore/verify`, `POST /retention/enforce`, `GET /diagnostic-bundle`.
- **Forwarders & Collection:** `POST /forwarders/generate-token`, `POST /forwarders/enroll`, `POST /forwarders/heartbeat`, `POST /forwarders/{id}/events`, `GET /forwarders/{id}/health` (returns 7 timestamps + `healthState`), `GET /forwarders/{id}/reconcile`, `POST /forwarders/{id}/suspend|unsuspend|revoke|rotate-token`, `GET /collection-health`, `PUT /collection-health/{id}/expectation`, `POST /collection-health/{id}/retry`.
- **Ingestion & Connectors:** `POST /ingest/upload/preview`, `POST /ingest/upload/commit`, `GET /connectors/catalog`, `POST /connectors/{id}/sync`, `GET /connectors/{id}/health`.
- **CSQL v2 Search & Logs:** `GET /search/fields`, `GET /search/autocomplete`, `POST /search/preview-plan`, `POST /search/execute`, `POST /search/cancel`, `GET/POST /search/hunts`, `GET/POST /search/bookmarks`.
- **AI Gateway & Triage:** `GET/POST /ai/providers`, `POST /ai/redact-preview`, `GET /ai/triage`, `PUT /ai/triage/{id}/review`, `GET /ai/performance`, `GET/POST /ai/evaluation`.
- **IR, DFIR & Graph:** `/incidents/*` (`/status`, `/priority`, `/reopen`, `/merge`, `/comments`, `/checklist`), `POST /evidence/upload`, `POST /evidence/{id}/access-link`, `GET /evidence/download/{id}`, `GET /dfir/graph`, `POST /dfir/graph/expand`, `GET/POST /evidence/graph/annotations`.
- **Reporting & Audit:** `GET /reports/catalog`, `POST /reports/generate`, `GET /reports/{id}/status`, `POST /reports/{id}/review`, `GET /reports/{id}/download`, `GET /reports/compliance`, `GET /audit/verify`.
- **SOAR & Collaboration:** `GET/POST /soar/playbook-definitions`, `POST /soar/actions`, `POST /soar/actions/{id}/approve`, `POST /soar/actions/{id}/verify-outcome`, `GET/POST /soar/emergency-stop`, `GET/POST /collaboration/channels`, `/messages`, `/attachments`, `/share`, `/presence`.
- **IAM:** `GET/PUT /users/{id}/access`, `GET/POST /users/{id}/temporary-access`, `POST /users/{id}/temporary-access/{grant_id}/revoke`.

## 2. Read-Only MCP Server (`cybershark_mcp/server.py`)
- **Transport & Protocol:** `stdio` JSON-RPC `2.0` (`2024-11-05`), `cybershark-defense` v`2.0.0`.
- **Startup Command:** `.\venv\Scripts\python.exe -m cybershark_mcp.server` with `CYBERSHARK_API_URL` and dedicated least-privilege `CYBERSHARK_API_TOKEN` in process environment.
- **Security Controls:** Strictly read-only (zero mutation, policy, or SOAR execution tools), HTTPS required for non-localhost endpoints, redirects disabled (`NoRedirect`), `_SAFE_ID_RE` identifier traversal guard, `MAX_RESULT_CHARS = 60,000`, `MAX_CALLS_PER_MINUTE = 120` (`CYBERSHARK_MCP_RPM`), prompt-injection disclaimer in `initialize`, explicit `outputSchema` on all `18` tools (`triage_queue`, `list_alerts`, `get_alert`, `list_incidents`, `get_incident`, `get_case_summary`, `get_asset`, `get_evidence_metadata`, `get_investigation_timeline`, `get_evidence_graph`, `get_source_health`, `get_report_status`, `get_detection_statistics`, `get_sla_status`, `entity_risk`, `search_events`, `ueba_analyze`, `map_severity`).
