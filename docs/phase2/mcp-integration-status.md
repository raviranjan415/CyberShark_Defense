# CyberShark Defense — MCP Server Integration Status (`cybershark_mcp/server.py`)

- **Protocol Version:** MCP JSON-RPC 2.0 (`2024-11-05`) over `stdio`
- **Server Identity:** `cybershark-defense` v`2.0.0`
- **Security Posture:** Strictly **read-only**, bearer-token authenticated (`CYBERSHARK_API_TOKEN`), HTTPS enforced for non-localhost endpoints, redirects disabled (`NoRedirect`), prompt-injection instructions included in `initialize`, identifier regex + `..` path-traversal rejection (`_SAFE_ID_RE`), sliding-window rate limiter (`MAX_CALLS_PER_MINUTE = 120` via `CYBERSHARK_MCP_RPM`), and `MAX_RESULT_CHARS = 60,000` truncation bound.

## Exposed Tools (18 Read-Only Tools — Exceeds Section 13 Requirement of 12+)

| # | Tool Name | Target REST Endpoint | Output Schema Present | Status |
| --- | --- | --- | --- | --- |
| 1 | `triage_queue` | `GET /api/v1/ai/triage` | Yes | VERIFIED |
| 2 | `list_alerts` | `GET /api/v1/alerts` | Yes | VERIFIED |
| 3 | `get_alert` | `GET /api/v1/alerts/{alertId}` | Yes | VERIFIED |
| 4 | `list_incidents` | `GET /api/v1/incidents` | Yes | VERIFIED |
| 5 | `get_incident` | `GET /api/v1/incidents/{incidentId}` | Yes | VERIFIED |
| 6 | `get_case_summary` | `GET /api/v1/incidents/{incidentId}` | Yes | VERIFIED |
| 7 | `get_asset` | `GET /api/v1/assets/{assetId}` | Yes | VERIFIED |
| 8 | `get_evidence_metadata` | `GET /api/v1/evidence/{evidenceId}` | Yes | VERIFIED |
| 9 | `get_investigation_timeline` | `GET /api/v1/investigations/{investigationId}` | Yes | VERIFIED |
| 10 | `get_evidence_graph` | `GET /api/v1/dfir/graph` | Yes | VERIFIED |
| 11 | `get_source_health` | `GET /api/v1/collection-health` | Yes | VERIFIED |
| 12 | `get_report_status` | `GET /api/v1/reports/{reportId}/status` | Yes | VERIFIED |
| 13 | `get_detection_statistics` | `GET /api/v1/detections/rules` | Yes | VERIFIED |
| 14 | `get_sla_status` | `GET /api/v1/dashboard/soc-performance` | Yes | VERIFIED |
| 15 | `entity_risk` | `GET /api/v1/detection-engine/entity-risk` | Yes | VERIFIED |
| 16 | `search_events` | `POST /api/v1/search/query` | Yes | VERIFIED |
| 17 | `ueba_analyze` | `POST /api/v1/detection-engine/ueba/analyze` | Yes | VERIFIED |
| 18 | `map_severity` | Local deterministic `backend.engine.severity_map` | Yes | VERIFIED |

## Honest Verification Scope
- JSON-RPC protocol framing (`initialize`, `tools/list`, `tools/call`), schema validation, path-traversal defense, and REST dispatch against FastAPI `TestClient` are verified in `tests/test_access_and_triage.py::test_group_review_and_mcp` and `tests/test_phase2_chat_soar_mcp_connectors.py::test_phase2_mcp_18_tools_connectors_catalog_and_soc_performance`.
- External desktop MCP client transport depends on operator configuration (`CYBERSHARK_API_URL` and `CYBERSHARK_API_TOKEN`).
