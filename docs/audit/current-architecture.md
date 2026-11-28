# CyberShark Defense AI — Current Architecture Audit (Phase 1)

**Audit Date:** 2026-11-25  
**Target Repository:** `d:\OneDrive\Desktop\Capstone Project`  
**Audit Scope:** Actual source inspection of `backend/`, `cybershark_forwarder/`, `src/`, `tests/`, and runtime configuration.

---

## 1. High-Level System Topology

CyberShark Defense AI is structured as a three-component monolith/agent system:

1. **FastAPI Backend Gateway (`backend/main.py`)**:
   - Exposes REST endpoints under `/api/v1` across 22 routers (`auth`, `forwarders`, `events`, `detections`, `incidents`, `assets`, `vulnerabilities`, `threats`, `evidence`, `ai`, `soar`, `connectors`, `audit`, `reports`, `users`, `search`, `posture`, `investigations`, `system_health`, `organizations`, `dfir`, `mitre`).
   - Exposes WebSocket endpoint `/ws` via `ConnectionManager` for `new_event`, `eps_pulse`, and `audit` broadcasts.
   - Startup `lifespan()` calls `Base.metadata.create_all(bind=engine)` and `seed_database(db)` on every boot.

2. **In-Process Engines (`backend/engine/` & `backend/dfir/`)**:
   - `EventStore` (`backend/engine/event_store.py`): In-memory dict + chronological list + inverted field/token index backed by append-only JSONL (`./data/events.jsonl`), capped at `MAX_IN_MEMORY_EVENTS = 100000`.
   - `CSQLEngine` (`backend/engine/csql_engine.py`): Pipelined query parser & executor (`search`, `where`, `fields`/`table`, `stats`, `sort`, `head`/`limit`, `tail`, `dedup`, `timechart`, `eval`, `rename`).
   - `DetectionEngine` (`backend/engine/detection_engine.py`): Sliding-window deterministic rules (`DET-AUTH-001` brute force, `DET-AUTH-002` success after failures, `DET-PROC-001` suspicious process patterns, `DET-NET-001` port scan) + IOC matching against hardcoded `THREAT_INDICATORS`.
   - `NaturalLanguageSearchEngine` (`backend/engine/nl_search.py`): Keyword/intent parser converting English queries to `EventStore` filters.
   - `ForensicJobOrchestrator` (`backend/dfir/orchestrator.py`) + 6 `ForensicAdapter` implementations (`backend/dfir/adapters/*`): `ThreadPoolExecutor`-backed asynchronous DFIR job runner.
   - `EvidenceService`, `ForensicReportService`, `EvidenceGraphService`, `MITREService`: DFIR integrity, 22-section report generation, 22-entity graph, and ATT&CK v15.1 mapping.
   - `SOAREngine`, `IncidentLifecycleEngine`, `EscalationEngine`: 12-step Evidence-Before-Action containment, 8-stage NIST lifecycle, and L1–L3/Manager escalation.

3. **Endpoint Telemetry Forwarder (`cybershark_forwarder/`)**:
   - `CyberSharkForwarder` (`forwarder.py`): Supports `production` mode (`FileTailerCollector` tailing `./data/forwarder_input.log` + `SystemCollector` host CPU/mem metrics) and `demo` mode (`SecurityTelemetryCollector` synthetic event generator).
   - Disk-backed `DiskBoundedQueue` (`buffer.py`) for outage resilience.

4. **React 18 + TypeScript Frontend (`src/`)**:
   - Vite 5 SPA using Zustand (`authStore`, `liveStreamStore`, `notificationStore`, `soarStore`, `uiStore`), TanStack React Query v5, Axios (`src/services/api/client.ts`), and Recharts.
   - Unified runner (`scripts/dev.js` / `start.bat`) spawns Uvicorn (`:8080`), Forwarder daemon, and Vite (`:3000`).

---

## 2. Architectural Gaps & Structural Weaknesses Observed

1. **In-Memory EventStore Bottleneck**: `EventStore` holds up to 100,000 events in Python dicts inside a single process (`RLock` global lock) backed by a flat `./data/events.jsonl` file. No partitioning, no time-based retention rotation, and no multi-worker shared state (if Uvicorn runs >1 worker, `EventStore` state diverges per process).
2. **SQLite Concurrency Ceiling**: `DATABASE_URL` defaults to `sqlite:///./cybershark.db`. While `timeout=30` and `check_same_thread=False` are set, SQLite does not support high-concurrency multi-writer workloads required for commercial multi-tenant production.
3. **Hardcoded In-Memory State in Routers**: `threats.py` serves a hardcoded 2-item list `THREAT_INDICATORS` instead of querying the `threat_indicators` DB table (`ThreatIndicatorModel`).
4. **Simulated / Unconnected Data Connectors**: `connectors.py` (`test-connection`, `create_connector`) creates DB records with `"status": "CONNECTED"` and returns canned sample JSON without performing real network/API/credential checks or background polling.
5. **Authentication & Tenant Isolation Inconsistencies**: Over 30 endpoints lack `Depends(get_current_user)`, WebSocket `/ws` has no token verification, `forwarders/{id}/events` skips auth when `Authorization` header is omitted, and `connectors.py` / `detections.py` fall back to `ORG-CYBERSHARK` when a tenant has 0 rows.
6. **Hardcoded Secret Fallbacks**: `backend/config.py` includes static fallback strings for `JWT_SECRET` and `ENROLLMENT_TOKEN`.
