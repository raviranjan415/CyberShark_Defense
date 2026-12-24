# CyberShark Defense — Controlled Load & Concurrency Testing Report

All tests below were executed empirically against an isolated `uvicorn` (`--workers 1`) server process on `127.0.0.1` (`12` logical CPUs, `15.31 GB` RAM, `Python 3.13.17`, SQLite WAL mode) via `scripts/benchmark_phase3.py` (`docs/phase3/artifacts/phase3_benchmark_results.json`). Untested higher multi-node clusters are reported explicitly rather than fabricated.

## 1. Progressive Concurrent Users Workload (Real HTTP Mix)
Each concurrent virtual user executed 4 mixed authenticated SIEM requests (`GET /api/v1/events`, `POST /api/v1/search/execute`, `GET /api/v1/dashboard/soc-performance`, `GET /api/v1/incidents`) cleanly over HTTP:

| Stage | Target Users | Total Requests | Errors (`>=500` / Timeout) | Avg Latency | p50 Latency | p95 Latency | p99 Latency | Throughput (RPS) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Stage 1 | `1` user | `4` | `0` (`0.0%`) | `75.19 ms` | `38.73 ms` | `189.25 ms` | `206.81 ms` | `12.67` | **PASS** |
| Stage 2 | `10` users | `40` | `0` (`0.0%`) | `490.32 ms` | `452.96 ms` | `1,043.93 ms` | `1,132.72 ms` | `19.79` | **PASS** |
| Stage 3 *(Before Fix)* | `50` users | `200` | `200` (`100% QueuePool Timeout`) | — | — | `15,028.66 ms` | — | `3.32` | **FAIL (Repaired)** |
| Stage 3 *(After Pool + CPU Fix)* | `50` users | `200` | **`0` (`0.0%`)** | `2,190.10 ms` | `2,053.96 ms` | `4,938.59 ms` | `5,194.43 ms` | `21.35` | **PASS** |
| Stage 4 | `100` users | `400` | **`0` (`0.0%`)** | `2,547.83 ms` | `2,502.75 ms` | `4,884.05 ms` | `5,399.27 ms` | `21.15` | **PASS** |
| Stage 5 | `250` users | `1,000` | **`0` (`0.0%`)** | `2,851.90 ms` | `2,701.48 ms` | `4,692.59 ms` | `5,089.02 ms` | `21.53` | **PASS** |
| Stage 6–8 | `500`, `1,000`, `2,000` users | — | — | — | — | — | — | — | **NOT TESTED** (Requires multi-worker Nginx + PostgreSQL + OpenSearch cluster beyond single-process SQLite sandbox) |

**Highest Sustainable Verified Concurrency (Single-Node SQLite Profile):** **`250` simultaneous simulated users (`1,000` concurrent requests, `0` errors, `~21.5 RPS` sustained across single-process Python GIL + SQLite)**. Notice latency scales linearly once all AnyIO workers serialize on sync SQLite endpoints (`p95 ~ 4.7–4.9s` at 50–250 users), clearly demonstrating why **Profile C (Enterprise MSSP)** requires multiple stateless Uvicorn workers behind Nginx + PostgreSQL (`<= 2s` p95 search SLA!).

## 2. Independent Event Ingestion EPS & Search Availability Benchmarks (Gzipped Protocol)

| EPS Stage | Submitted Events | Persisted Events | Event Loss | Total Batch Elapsed | Achieved Burst Rate | Avg Ingest HTTP Latency | Post-Ingest Search Latency | Gzip Compression Ratio |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10` | `10` | `10` | `0` | `53.00 ms` | `188.7 EPS` | `41.12 ms` | `11.64 ms` | `0.1636` |
| `100` | `100` | `100` | `0` | `99.25 ms` | `1,007.5 EPS` | `90.30 ms` | `8.32 ms` | `0.0719` |
| `500` | `500` | `500` | `0` | `440.66 ms` | `1,134.7 EPS` | `428.13 ms` | `9.11 ms` | `0.0615` |
| `1,000` | `1,000` | `1,000` | `0` | `1,018.09 ms` | **`982.2 EPS`** | `496.78 ms` | **`8.78 ms`** | `0.0608` |

## 3. Acceptance Targets Assessment (Section 14)
- **Bounded Search `p95 < 2s` Target:** **PASS** on single-node `EventStore` search (`2.331 ms` @ `100k` events; `8.78–11.64 ms` end-to-end HTTP search; `1,043.9 ms` mixed `Users=10`); **PARTIAL** under `50–250` concurrent heavy dashboard+search requests against 1 Uvicorn worker (`p95 = 4.69–4.94s`).
- **Ingestion-to-Search Latency `< 10s` (Preferred) & `< 30s` (Pilot Target):** **PASS** across all `10–1,000` EPS HTTP tests (`ingest + search < 0.52s` total!).
- **Zero Unexplained Event Loss / Zero Duplicate Logical Cases:** **PASS** (`0` dropped events across `1,610` benchmark events and `80/80` smoke restart events).
- **99.9% API Availability Target:** **NOT TESTED** over multi-week production uptime (cannot be declared from a minutes-long local benchmark).
