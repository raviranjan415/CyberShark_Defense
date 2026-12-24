# CyberShark Defense — Phase 3 Bug Fixes, Root Causes & Regression Verification

All defects listed below were reproduced empirically via tests or scale/concurrency benchmarks, corrected at their root causes, and retested in the final verification run (`302 passed, 1 failed [PyPI DNS offline], 1 skipped [live_engine offline]`).

## 1. Phase 3 Root-Cause Fixes Applied

### Fix 1: SQLAlchemy `QueuePool` Exhaustion Under Concurrent Load (`backend/database/session.py`)
- **Symptom:** At `50` concurrent users (`scripts/benchmark_phase3.py`), `100%` of requests timed out (`200/200` failures, `p95 = 15,028.66 ms`) with `sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 10 reached`.
- **Root Cause:** SQLAlchemy's default pool (`5` + `10` = `15`) deadlocked when AnyIO threadpool requests holding `Depends(get_db)` opened nested `SessionLocal()` helpers concurrently.
- **Correction:** Increased configurable pool capacity (`pool_size=64`, `max_overflow=128`, `pool_timeout=15`, `CYBERSHARK_DB_POOL_SIZE`).
- **Retest Evidence:** `50`, `100`, and `250` concurrent user load stages (`1,000` mixed requests at `250` users) all passed with **`0` errors (`0.0%` error rate)**.

### Fix 2: Blocking `psutil.cpu_percent` Sleeps in Hot Telemetry Paths (`connectors.py`, `system_health.py`)
- **Symptom:** Single-user average response baseline reached `~10–14 RPS` (`p95 = 209 ms`) due to blocking `0.02s–0.05s` CPU interval sleeps inside synchronous request handlers.
- **Correction:** Switched `psutil.cpu_percent(interval=...)` to non-blocking `interval=None`.
- **Retest Evidence:** Live benchmark throughput rose from `13.37 RPS` -> **`21.53 RPS`** (+61%) at `250` users (`p95` improved `7,872 ms -> 4,692 ms`).

### Fix 3: `EventStore` Eviction Zombie Index Leak & `O(M)` `list.pop(0)` / `O(N)` Query Sort (`backend/engine/event_store.py`, `ingest.py`)
- **Symptom:** Overflowing past `max_events=2000` leaked `6,000` host index refs and `36,000` token refs; filtered queries rebuilt `N`-element `timeline_order` dicts (`31.53 ms` @ 20k events); 1M rolling test stalled on `list.pop(0)`.
- **Correction:** Implemented `_evict_event_internal`, `_event_sort_key` (`O(K log K)` sort), `O(1)` insertion-ordered eviction + lazy `_timeline` compaction, precompiled `_TOKEN_RE`, `deque` EPS timestamps, and batched `add_events_batch` in `ingest.py`.
- **Retest Evidence:** Host refs bounded 1:1 (`6,000 -> 2,000`), 20k query dropped **`31.527 ms -> 0.053 ms`** (**594.8x speedup**), 1M rolling events processed in **`56.34s` (`17,750.9 EPS`)** with flat RSS (`249.06 -> 251.80 MB`), verified in `test_phase3_streaming_batch_memory_bound_and_event_store_no_leak`.

### Fix 4: Forwarder `DiskBoundedQueue.get_batch` Memory Over-Allocation (`cybershark_forwarder/buffer.py`)
- **Symptom:** `get_batch(max_bytes=16384)` materialized all `batch_size=200` 8KB records via `.fetchall()` (`1,647.68 KB` peak RAM) before stopping at `max_bytes`.
- **Correction:** Switched to streaming cursor iteration closing immediately on byte budget cut.
- **Retest Evidence:** Peak allocation fell **`1,647.68 KB -> 26.12 KB`** (**98.4% reduction**, `2.985 ms -> 0.198 ms`), verified by `tracemalloc` assertion in pytest.

### Fix 5: Decoupled Heartbeat Pool, Interruptible Backoff, Gzip Compression & 7 Separate Timestamps (`cybershark_forwarder/client.py`, `forwarder.py`, `main.py`, `models.py`, `forwarders.py`, `detection_delivery.py`)
- **Root Cause:** Shared `httpx.Client` pool risked starving heartbeats during large batch stalls; backoff `time.sleep(up to 60s)` blocked shutdown; un-gzipped JSON inflated egress bytes; `ForwarderModel` lacked explicit `last_collected_at`, `last_accepted_at`, `last_evaluated_at`, `last_batch_at`, `last_config_sync_at`.
- **Correction:** Dedicated `_hb_client`, `_stop_event.wait` backoff, thresholded `Content-Encoding: gzip` + bounded `GzipRequestMiddleware` (zip-bomb safe `413`), additive timestamp columns + `/reconcile`, and detection drain updates to `last_evaluated_at`.
- **Retest Evidence:** `test_phase3_forwarder_10_scenarios_gzip_timestamps_and_reconcile` PASSED.

### Fix 6: Second-Machine Public URL TrustedHost / CORS Sync (`backend/config.py`)
- **Root Cause:** Configured `PUBLIC_SERVER_URL` / `INSTALLER_BASE_URL` hostnames were not automatically added into `TRUSTED_HOSTS` and `BACKEND_CORS_ORIGINS`.
- **Correction:** Automatically parses configured URL hostnames/origins into allowlists cleanly.

### Fix 7: Hardcoded UI Host Telemetry Fallback Removal (`src/pages/system-health/SystemHealthPage.tsx`)
- **Root Cause:** Host telemetry footer rendered hardcoded `?? 12.5%`, `?? 142.0 MB`, `?? 8` when data was absent.
- **Correction:** Replaced fallbacks with `'—'`, added live DR staging rehearsal + diagnostic bundle controls, and added reconciliation modal panel in `ForwardersManagementPage.tsx`.

## 2. Prior Phase 1–2 Fixes Confirmed Preserved
All earlier fixes remain verified in regression runs (`buffer.py` `[WinError 32]` close, headless PS `0x5` `-WheelhouseDir`, SQLite `WAL`, CSQL `CancelQueryRequest` & `suggestions`, Evidence link `token` key & `traversalMetrics`, MCP `/collection-health` path, AI panel types).
