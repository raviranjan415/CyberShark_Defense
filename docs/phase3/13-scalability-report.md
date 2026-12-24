# CyberShark Defense — Horizontal Scalability & Deployment Profiles Report

## 1. Multi-Worker Readiness Audit & Implemented Safeguards
- **Receipt Serialization vs. Shared Persistence:** `backend/engine/forwarder_delivery.py` serializes single-process SQLite deliveries cleanly via `threading.RLock()`. For distributed multi-replica API gateways (`Profile C`), `backend/engine/detection_delivery.py::drain()` now uses:
  - `query.with_for_update(skip_locked=True)` automatically when `DATABASE_URL` targets **PostgreSQL**, preventing duplicate row claims across concurrent workers.
  - `redis_service.acquire_scheduler_lock("detection_delivery_tick", ttl_seconds=12)` when `REDIS_ENABLED=true` so periodic gap sweeps execute cleanly without split-brain duplication.
- **Safety Guardrail Against Misconfiguration:** Multiple receiver workers against SQLite file storage remain explicitly unsupported (`forwarder_delivery.py` warning docstring & deployment profiles enforce PostgreSQL + Redis + OpenSearch before `--workers > 1`).

## 2. Deployment Architecture Profiles & Hardware Sizing

| Profile | Intended Workload | Backend / DB / Search Stack | Recommended Minimum Hardware | Status |
| --- | --- | --- | --- | --- |
| **A: Local & Development** | `1–5` endpoints, lab validation, `<= 100` EPS, `<= 10` active users | Single Uvicorn (`workers=1`), SQLite WAL, in-memory/JSONL `EventStore`, optional local Ollama | `2–4 vCPU`, `4–8 GB RAM`, `20 GB SSD` | **VERIFIED** locally |
| **B: Small Business & Pilot** | `5–100` endpoints, `<= 1,000` EPS burst, `10–100` concurrent users | Docker Compose (`docker-compose.yml`): PostgreSQL 16 + OpenSearch `2.17.1` + Redis 7.4 + Backend + HA/Nginx TLS | `4–8 vCPU`, `12–16 GB RAM`, `250 GB NVMe SSD` | **PARTIAL** (Compose/DB/OpenSearch drivers verified; full Stack live soak `BLOCKED` offline) |
| **C: Enterprise & MSSP** | `100–2,000+` endpoints, `> 1,000` EPS, `250–2,000` concurrent analysts, multi-tenant SLA | Load-balanced stateless FastAPI workers behind Nginx/HAProxy + Managed PostgreSQL + OpenSearch cluster + Redis Streams workers + S3 DFIR vault | API tier `2+ nodes x (8 vCPU, 16 GB RAM)` + Indexer `3 nodes x (8–16 vCPU, 32 GB RAM)` + Postgres `4–8 vCPU, 16 GB RAM` | **NOT TESTED** at multi-node scale |

## 3. EventStore & Detection Engine Scaling Curve (`1k -> 1M`)
Measured in `docs/phase3/artifacts/phase3_benchmark_results.json`:
- `1,000` events: `0.032s` (`30,872 EPS` local batch ingest), query avg `0.0084 ms`, `p95 = 0.012 ms`, `+3.05 MB` RSS.
- `10,000` events: `0.298s` (`33,586 EPS`), query avg `0.0559 ms`, `p95 = 0.096 ms`, `+28.59 MB` RSS.
- `100,000` events: `3.519s` (`28,420 EPS`), query avg `1.2468 ms`, `p95 = 2.331 ms`, `+220.59 MB` RSS (`CSQL` 100 queries parse = `5.474 ms`).
- `1,000,000` rolling events (`max_events=20,000`): `56.34s` (`17,750.9 EPS` sustained batch + disk flush), RSS stabilized `249.06 -> 251.80 MB` with `0` index leaks.
- **Controlled Failover Caveat:** Automated multi-replica `kill -9` failover testing against PostgreSQL/Redis containers was not executed inside the single-host Windows sandbox (`PARTIAL` pending Compose lab bring-up).
