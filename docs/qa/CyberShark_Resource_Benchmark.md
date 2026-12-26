# CyberShark Defense — Resource Optimization, Concurrency & Dataset Scaling Benchmark

**Hardware Host:** Windows 11/10 Single Workstation, 12 CPU Cores, `15.31 GB` RAM  
**Primary Sources:**
- Wave 2 Concurrency Optimization (`concurrency_after_results.json`)
- Wave 2 Uninterrupted 60.66m Forwarder Soak (`soak_60min_results.json`)
- Rebuilt Clean Release Metrics (`lightweight_final_metrics.json` & `lightweight_final_qa_results.json`)
- Dataset CSQL Scaling (`forwarder_and_load_results.json`)

---

## 1. Before-and-After Clean Release Resource Measurements

| Metric | Before (Dev Workspace Baseline) | After (`CyberShark_Defense_Lightweight_Final.zip`) | Verified Delta / Evidence |
|---|---|---|---|
| Source / Application Tree (excl. `.git`, `venv`, `node_modules`) | `201.02 MB` (`1,006` files, `210,787,512 B`) | **`7.25 MB`** (`508` files, `7,603,881 B`) | **`-96.4%` installed footprint** (tests, dev mocks, datasets, models, DBs, docs excluded) |
| Clean Customer Release Archive (`ZIP`) | N/A | **`2.03 MB`** (`2,130,659 B`) | SHA-256: `94091d5d62e3537649a4614eb3a41fab88ae008affde4c6c641007bc5d326397` |
| Production Python Dependencies (`requirements.txt`) | `20+` (mixed with `pytest`, `pyotp`, `apscheduler`, `pySigma`) | **`18`** pinned packages (`PyYAML==6.0.4` explicit; `requirements-dev.txt` split) | Zero test frameworks, PyTorch, or third-party scheduler/OTP libs shipped |
| Frontend Bundle Hygiene (`dist/`) | `1` mock leak hit (`dist\assets\index-Cr6pkG4a.js`) | **`0` mock hits (`[]`), `0` `src/` mocks, `0` `wazuh` UI leaks** | Rebuilt with `VITE_DEMO_MODE=false` & verified in clean install QA |
| Cold Startup / Cold Restart Time | — | Cold **`6.73 s`** / Restart **`4.32 s`** | Measured on clean extracted `run_local.py` (with `pytest`/`pyotp`/`apscheduler`/`sigma` blocked) |
| Clean Server Process RAM (`Idle -> Active`) | — | **`134.68 MB` idle -> `143.00 MB` active** (60m avg `74.41 MB` / peak `144.85 MB`) | Isolated clean install QA & 60.66m soak telemetry |
| Forwarder RAM & CPU (`60.66m` Soak) | Standalone `50.84 MB` | **Windows `33.27 MB` avg / `53.20 MB` peak (`5.85%` avg CPU); WSL2 `50.24 MB` peak RSS** | Bounded `initial_backfill=5` + sibling-safe rotation |
| Network Wire Efficiency (`gzip` batching) | `5,690 B` raw JSON (50 events) | **`12.18x` on 50 events (`467 B`)**; **`3.27x` real 60m Win mix (`1,037,226 -> 316,915 B`)** / **`2.44x` WSL2 (`269,857 -> 110,670 B`)** | Continuous compression across 60.66 minutes |
| CSQL Query Latency (`n=1` -> clean CSQL) | `32.92 ms p50` | **`13.36 ms p50` / `17.74 ms p95`** (`33.16 ms` in external clean-release E2E) | `backend/engine/csql_engine.py` |

---

## 2. Concurrent Analyst Session Bottleneck Fixes & `1 -> 250` Comparison

### Bottlenecks Diagnosed (`cProfile`) & Fixed
1. **CSQL Facet CPU Bottleneck:** `csql_engine._compute_facets` spent ~96% of request CPU normalizing nested paths (`~240k` calls / `5.99M` `.lower()` calls per 25 queries), stalling the Python GIL across concurrent workers. **Fix:** Single-pass exact/fallback field resolution, fast UTC hourly timestamp bucketing, skipped `MATCH_ALL` full scans, and per-store mutation-seq aggregation caching (`_agg_cache`).
2. **Per-Request DB Session Churn (`deps.py`):** Up to 6 redundant `SessionLocal()` opens per authenticated request. **Fix:** Request-scoped `_REQ_PERM_CTX` contextvar cache + single joined `UserModel`/`SessionModel` query in `get_current_user` (while keeping sync permission callables compatible with `ingest.py`/`soar.py`).
3. **ASGI / Router Overhead (`main.py`, `events.py`, `search.py`, `audit.py`, `audit_logger.py`, `incidents.py`, `reports.py`, `triage.py`):** Replaced `BaseHTTPMiddleware` wrappers with pure ASGI middlewares, raised `anyio` default thread limiter (`40 -> 128`), batched `AssetModel` lookups (eliminating N+1 queries), switched to SQL pagination (`offset`/`limit`) + composite index `ix_audit_org_seq` on `AuditLogModel`, scalar `chain_seq` hash lookups, `.count()` in compliance reports, and single WAL commit on search+audit.

### Before vs After Concurrent Benchmark (Identical 6-Endpoint Workload)

| Concurrent Analysts | Before `p50` (ms) | Before `p95` (ms) | Before RPS | After `p50` (ms) | After `p95` (ms) | After `p99` (ms) | After RPS | Errors | After RSS (MB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `1` (`4 req`) | `32.92 ms` | `126.77 ms` | `16.56 rps` | **`13.36 ms`** | **`17.74 ms`** | `17.74 ms` | **`60.52 rps`** | `0` | `138.57 MB` |
| `5` (`20 req`) | `65.64 ms` | `326.74 ms` | `30.99 rps` | **`28.94 ms`** | **`49.38 ms`** | `49.38 ms` | **`138.41 rps`** | `0` | `141.25 MB` |
| `10` (`40 req`) | `274.82 ms` | `663.22 ms` | `31.74 rps` | **`62.03 ms`** | **`107.20 ms`** | `112.72 ms` | **`136.69 rps`** | `0` | `145.11 MB` |
| `25` (`100 req`) | `494.07 ms` | `997.53 ms` | `38.77 rps` | **`180.02 ms`** | **`248.53 ms`** | `346.19 ms` | **`125.76 rps`** | `0` | `153.39 MB` |
| `50` (`200 req`) | `1000.44 ms` | `1836.35 ms` | `42.74 rps` | **`410.07 ms`** | **`766.51 ms`** | `1100.54 ms` | **`101.83 rps`** | `0` | `168.65 MB` |
| `100` (`400 req`) | `1655.90 ms` | `3733.66 ms` | `43.02 rps` | **`581.91 ms`** | **`1571.81 ms`** | `1974.01 ms` | **`122.47 rps`** | `0` | `184.97 MB` |
| **`250` (`1,000 req`)** | `2448.59 ms` | `5538.86 ms` | `41.53 rps` | **`306.20 ms`** (`-87.5%`) | **`1475.47 ms`** (`-73.4%`, `<2s target`) | **`2462.90 ms`** | **`257.68 rps`** (`6.2x`) | **`0` (`0.0%`)** | **`207.10 MB`** |

**Per-Endpoint Latency at `n = 250` (`concurrency_after_results.json`):**
- `/events?limit=25`: `p50=242.13ms`, `p95=1342.14ms`, `max=2467.61ms`
- `/reports/compliance`: `p50=288.63ms`, `p95=1448.01ms`, `max=2580.64ms`
- `/incidents`: `p50=306.89ms`, `p95=1472.55ms`, `max=2577.56ms`
- `/audit?limit=20`: `p50=335.20ms`, `p95=1478.89ms`, `max=2617.36ms`
- `/ai/triage`: `p50=312.79ms`, `p95=1552.87ms`, `max=2647.35ms`
- `/search/query`: `p50=395.91ms`, `p95=1572.70ms`, `max=2810.15ms`

---

## 3. Dataset-Size CSQL Search Scaling (`1,000 -> 50,000` Hot Events)

| Hot Event Volume | JSONL Storage (`MB`) | CSQL `p50` (ms) | CSQL `p95` (ms) | CSQL `p99` (ms) | Bench Process RSS (`MB`) |
|---:|---:|---:|---:|---:|---:|
| `1,000` | `0.44 MB` | `24.97 ms` | `55.54 ms` | `55.77 ms` | `398.65 MB` *(pre-GC initial heap)* |
| `10,000` | `4.37 MB` | `295.39 ms` | `592.88 ms` | `597.69 ms` | `171.17 MB` |
| `25,000` | `10.94 MB` | `310.18 ms` | `587.74 ms` | `591.60 ms` | `216.47 MB` |
| `50,000` | `21.88 MB` | `370.07 ms` | `634.30 ms` | `635.24 ms` | `258.19 MB` |

*(Scale ceiling note: `100,000`–`1,000,000+` multi-node OpenSearch cluster stress remains **UNTESTED** on this single workstation).*
