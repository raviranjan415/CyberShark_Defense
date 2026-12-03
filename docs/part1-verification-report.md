# CyberShark Defense — Part 1 Root-Cause & Verification Report

## Scope
Part 1 remediation focused strictly on session/WebSocket stability, storage & ingestion pipeline consolidation, endpoint forwarder delivery reliability, and removal of silent UI mock/dummy fallbacks.

---

## Root Causes Diagnosed & Fixed

### 1. Unexpected Logouts & WebSocket Disconnects (Task 1)
- **Root causes:** Short/unrotated access tokens, absence of `401` refresh queueing on concurrent dashboard polls, Bearer auth accepting arbitrary token shapes without `token_type` enforcement, and missing WS keepalive ping/pong + fresh-token reconnects.
- **Fixes applied:**
  - `backend/config.py`: Set `ACCESS_TOKEN_EXPIRE_MINUTES = 30` and `REFRESH_TOKEN_EXPIRE_DAYS = 7`.
  - `backend/database/models.py`: Added `refresh_token_hash` and `refresh_expires_at` on `SessionModel`.
  - `backend/api/deps.py`: Added `create_refresh_token()` and `token_type` validation (`"access"` vs `"refresh"`), rejecting `"refresh"` tokens on Bearer API routes.
  - `backend/api/routers/auth.py`: Added `POST /api/v1/auth/refresh` rotating refresh tokens and revoking consumed tokens; updated `/login`, `/register`, and `/logout` to issue and revoke paired tokens.
  - `src/services/api/client.ts`, `src/services/api/auth.ts`, `src/store/authStore.ts`, `src/types/index.ts`: Added single-flight `isRefreshing` + `refreshSubscribers` `401` retry queue and dispatched `cybershark_token_refreshed`, redirecting to `/login` only if refresh itself fails.
  - `backend/main.py` & `src/services/websocket/socketService.ts`: Added `/ws` `"ping"` -> `{"type": "pong", ...}` responses, 20s heartbeat + 50s pong timeout, exponential backoff (`1s..30s`), logout socket teardown, and TypeScript safe narrowing for `'pong'` frames.

### 2. Split-Brain Storage, Index Drift & Silent Fallback Writes (Task 2)
- **Root causes:** Duplicate client modules under `backend/core/`, divergent ingestion paths, and silent JSONL fallback writes even when `OPENSEARCH_ENABLED=true`.
- **Fixes applied:**
  - Removed duplicate `backend/core/opensearch.py`, `backend/core/redis_bus.py`, and `backend/core/postgres.py`; consolidated on `backend/infrastructure/opensearch.py`, `backend/infrastructure/redis.py`, `backend/infrastructure/postgres.py`, and `backend/infrastructure/index_manager.py`.
  - Standardized daily logs indices on `LOGS_INDEX_PREFIX = "cybershark-logs"`, `LOGS_INDEX_PATTERN = "cybershark-logs-*"`, and `daily_logs_index_name()` (`cybershark-logs-YYYY.MM.DD`).
  - Unified `/ingest`, `/ingest/hec`, `/ingest/syslog`, `/forwarders/{id}/events`, and `/events/ingest` onto `build_canonical_envelope()` + `ingest_canonical_events()` in `backend/api/routers/ingest.py`, publishing accepted events to Redis Stream `cybershark:stream:events`.
  - Restricted JSONL persistence in `backend/engine/event_store.py` (`if persist and not settings.OPENSEARCH_ENABLED and self.persist_path:`) so `OPENSEARCH_ENABLED=true` fails loudly with HTTP `503` instead of falling back silently.
  - Routed `/api/v1/logs/search`, `/api/v1/events`, `/api/v1/search`, `csql_engine.py`, and `nl_search.py` to `opensearch_service` (`cybershark-logs-*`) when `OPENSEARCH_ENABLED=true`, and added `id`, `event_id`, `forwarderId`, and `agent_id` to full-text tokenization and OpenSearch `simple_query_string` fields.

### 3. Forwarder Heartbeat Stalls, Buffer Durability & Zero-Log Ingestion (Task 3)
- **Root causes:** Heartbeat coupled inside main collection/flush loop, non-WAL queue persistence, Windows Event Log bookmark stalls after channel clear/wrap, and lack of collector error telemetry.
- **Fixes applied:**
  - `cybershark_forwarder/forwarder.py`: Moved heartbeats to a dedicated `CyberSharkHeartbeatThread` (`_heartbeat_loop`) decoupled via `threading.Event` and reported `events_collected`, `events_sent`, `events_buffered`, `last_error`, and `collector_status`.
  - `cybershark_forwarder/buffer.py` & `tests/test_forwarder.py`: Rewrote `DiskBoundedQueue` on SQLite WAL (`forwarder_buffer.db` with `event_queue` & `buffer_counters`), adding explicit `close()` / `__del__` handle release and fixture cleanup.
  - `cybershark_forwarder/collectors/windows_event_collector.py`, `file_tailer.py`, `linux_collector.py`: Added `_get_latest_record_id()` bookmark auto-reset on cleared/wrapped channels, `{offset, inode}` JSON checkpoints, and `get_collector_status()` + `collection_errors` exposure.
  - `backend/api/routers/forwarders.py` & `backend/database/models.py`: Added `collector_status_json` on `ForwarderModel` and accepted both camelCase and snake_case heartbeat diagnostics in `HeartbeatRequest`.
  - `deploy/installers/install.ps1`: Enhanced `LocalSystem` (`NT AUTHORITY\SYSTEM`, `-RunLevel Highest`) scheduled task execution and non-admin `Event Log Readers` guidance.

### 4. Silent Frontend Mock Fallbacks (Task 4)
- **Fixes applied:**
  - `.env` & `.env.example`: Replaced `VITE_USE_MOCK_API=false` with `VITE_DEMO_MODE=false` (`import.meta.env.VITE_DEMO_MODE === 'true'`).
  - `DashboardPage.tsx`, `LogsExplorerPage.tsx`, `LiveMonitorPage.tsx`, `IncidentsPage.tsx`, `AssetsPage.tsx`, `SystemHealthPage.tsx`, `ForwardersManagementPage.tsx`: Preserved existing Tailwind UI layout while removing hardcoded mock/dummy fallbacks, surfacing real API error banners + retry actions, and rendering honest empty states plus `Buffered` / `Collected` forwarder telemetry.

---

## Verified Test & Build Evidence (Observed Post-Final-Edit)

### Frontend TypeScript & Vite Production Build
- Command: `npm run build` (`tsc && vite build`)
- Result: **Passed (exit code `0`)** — `2576 modules transformed`, built in `10.27s` (`dist/assets/index-mrR8ztzt.js`, `1,266.99 kB`).

### Backend & Windows PowerShell Installer Pytest Suite
- Command:
  ```powershell
  .\venv\Scripts\python.exe -m pytest -v tests/test_part1_pipeline_stability.py tests/test_batch1_core_storage.py tests/test_phase1_infrastructure_and_ingest.py tests/test_phase2_fluentbit_and_agents.py tests/test_forwarder.py tests/test_p0_forwarder_remediation.py tests/test_foundational_windows_lan.py tests/test_schema_migrations.py tests/test_auth_security.py tests/test_search.py tests/test_installer_and_enrollment.py
  ```
- Result: **37 passed, 0 failed, 0 errors, 2 warnings in 83.11s (`0:01:23`)** (exit code `0`).
- Suites verified:
  - `tests/test_part1_pipeline_stability.py` (3/3 passed)
  - `tests/test_batch1_core_storage.py` (3/3 passed)
  - `tests/test_phase1_infrastructure_and_ingest.py` (4/4 passed)
  - `tests/test_phase2_fluentbit_and_agents.py` (2/2 passed)
  - `tests/test_forwarder.py` (3/3 passed, zero teardown errors)
  - `tests/test_p0_forwarder_remediation.py` (1/1 passed)
  - `tests/test_foundational_windows_lan.py` (4/4 passed)
  - `tests/test_schema_migrations.py` (2/2 passed)
  - `tests/test_auth_security.py` (8/8 passed)
  - `tests/test_search.py` (4/4 passed)
  - `tests/test_installer_and_enrollment.py` (3/3 passed, including fresh PowerShell E2E)

### Verification Scope Note
- In automated tests (`test_part1_pipeline_stability.py`, `test_phase1_infrastructure_and_ingest.py`), OpenSearch indexing/queries and Redis Streams delivery are exercised via FastAPI `TestClient` with mocked/in-process clients alongside real SQLite/SQLAlchemy, real forwarder SQLite WAL buffering, real JWT/WS handlers, and real Windows PowerShell `install.ps1` execution. Live multi-container Docker OpenSearch/Redis execution requires starting those compose services in your target runtime environment.
