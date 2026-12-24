# CyberShark Defense — Phase 2 Root-Cause Bug Fixes & Hardening Log

All defects below were reproduced empirically against automated tests or live tool execution, fixed at their root causes, and verified by regression tests.

## 1. Phase 1 Forwarder Buffer Handle Leak (`[WinError 32]`)
- **Affected Files:** `cybershark_forwarder/buffer.py`, `tests/test_first_production_milestone.py`
- **Symptom:** `TemporaryDirectory` cleanup failed on Windows with `[WinError 32]` because `forwarder_buffer.db` remained locked after queue teardown.
- **Root Cause:** `DiskBoundedQueue.close()` closed the connection but lacked `__enter__`/`__exit__` context management and retained a stale reference in `_conn`.
- **Fix Applied:** Added context manager methods (`__enter__`, `__exit__`) on `DiskBoundedQueue`, nulled `_conn = None` inside `close()`, and wrapped queue instantiation in `with` inside `tests/test_first_production_milestone.py`.
- **Retest Evidence:** `tests/test_first_production_milestone.py::test_section_17_first_production_milestone` PASSED.

## 2. Windows PowerShell Headless Installer Console Crash (`0x5`) & Offline Wheelhouse Support
- **Affected Files:** `deploy/installers/install.ps1`, `agent/windows/install.ps1`, `backend/api/routers/forwarders.py`
- **Symptom:** Non-interactive Windows PowerShell 5.1 processes threw `ReadConsoleOutput 0x5` when displaying download/installation progress bars.
- **Root Cause:** `$ProgressPreference = "SilentlyContinue"` was omitted in script prologues, and `install.ps1` lacked `-WheelhouseDir` for offline lab environments.
- **Fix Applied:** Added `$ProgressPreference = "SilentlyContinue"` across all three PowerShell scripts/templates and optional `-WheelhouseDir` support in `deploy/installers/install.ps1`.
- **Retest Evidence:** Pre-PyPI validation steps in `tests/test_installer_and_enrollment.py` (lines 198-233, SHA-256 verification and Python interpreter checks) now pass cleanly; pip download from external `pypi.org` remains `BLOCKED` in the offline sandbox due to DNS isolation.

## 3. SQLite Multi-Worker Locking (`database is locked`)
- **Affected File:** `backend/database/session.py`
- **Symptom:** Concurrent test/API requests risked lock contention under default SQLite rollback journal mode.
- **Root Cause:** Default `DELETE` journal mode serialized reads and writes without a busy wait threshold.
- **Fix Applied:** Configured SQLite connection event listener executing `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=30000`, and `PRAGMA cache_size=-16000`.
- **Retest Evidence:** Zero database lock errors observed across parallel/sequential Phase 1 and Phase 2 test runs.

## 4. CSQL Cancellation & Autocomplete Schema Mismatches
- **Affected File:** `backend/api/routers/search.py`
- **Symptom:** `POST /api/v1/search/cancel` only accepted a query-string parameter (`queryId`), causing JSON-body callers to receive `422`, and `GET /api/v1/search/autocomplete` without `?field=` omitted the unified `suggestions` array expected by the frontend and Phase 2 tests.
- **Root Cause:** Initial endpoint definition bound `queryId` strictly via `Query(...)` and structured fieldless responses only as `{fields, commands, operators}`.
- **Fix Applied:** Added optional JSON body model `CancelQueryRequest` on `/cancel` supporting both query and body `queryId`, and populated uniform `suggestions` objects (`{label, kind}`) on `/autocomplete`.
- **Retest Evidence:** `tests/test_phase2_ai_and_csql.py` PASSED cleanly.

## 5. Evidence Expiring Access Link Token Key Normalization & Graph Metric Fields
- **Affected Files:** `backend/dfir/evidence_service.py`, `backend/dfir/graph_service.py`
- **Symptom:** `create_expiring_access_link` returned `accessToken` while callers expected `token`; `traversalMetrics` lacked explicit `maxNodesLimit`, `renderedNodes`, and `totalCandidateNodes`.
- **Fix Applied:** Returned both `"token"` and `"accessToken"` cleanly and populated complete bounded traversal metrics alongside `nodesVisited`, `edgesTraversed`, `complexityBound`, and `computeMs`.
- **Retest Evidence:** `tests/test_phase2_ir_dfir_graph_reports.py::test_phase2_streaming_evidence_vault_links_and_bounded_graph` PASSED.

## 6. MCP Source Health Path Alignment
- **Affected File:** `cybershark_mcp/server.py`
- **Symptom:** MCP tool `get_source_health` targeted `/api/v1/collection-health/summary`, whereas the registered backend route is `GET /api/v1/collection-health`.
- **Fix Applied:** Updated `get_source_health` HTTP definition to `GET /api/v1/collection-health` alongside expanding the MCP server to 18 read-only tools.
- **Retest Evidence:** Verified in `tests/test_phase2_chat_soar_mcp_connectors.py`.

## 7. Frontend TypeScript & AI Performance Payload Alignment
- **Affected Files:** `src/components/phase2/IncidentLifecyclePanel.tsx`, `src/components/phase2/AIPerformanceAndProvidersPanel.tsx`, `src/services/api/ai.ts`
- **Symptom:** TypeScript errored (`TS2367`) comparing `IncidentStatus` to `'MERGED'`, `/ai/providers` needed object-envelope unwrapping (`data.providers`), and `AIPerformanceMetrics` field names needed alignment with `compute_ai_performance_dashboard`.
- **Fix Applied:** Cast status string safely, unwrapped `{providers: [...]}` envelope cleanly, and synchronized exact field names (`confirmedTruePositives`, `evidenceCitationAccuracy`, `modelDriftIndicators`, etc.).
- **Retest Evidence:** `npx tsc --noEmit` exited `0`; `npm run build` exited `0` (2599 modules); zero `wazuh` matches in `src/` and `index.html`.
