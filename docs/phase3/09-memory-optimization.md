# CyberShark Defense — Space Complexity & Memory Optimization Report

Every before/after figure below was directly measured on this Windows x64 workspace (`Python 3.13.17`, `tracemalloc`, `psutil`) via `docs/phase3/artifacts/baseline_metrics.json`, `after_metrics.json`, and `phase3_benchmark_results.json`.

## 1. Empirical Memory Optimization Results

| Subsystem & File | Root Cause Found | Optimization Applied | Before Measurement | After Measurement |
| --- | --- | --- | --- | --- |
| **Forwarder Spool (`cybershark_forwarder/buffer.py::get_batch`)** | `SELECT ... LIMIT batch_size` called `.fetchall()`, materializing all 200 × 8KB records (~1.6MB) in Python RAM before applying `max_bytes=16KB` cut | Streaming SQLite cursor iteration stopping immediately when `batch and size > max_bytes`, with explicit `cur.close()` | `1,647.68 KB` peak allocation (`2.985 ms`) | **`26.12 KB`** peak allocation (`0.198 ms`) — **98.4% reduction / 63.1x smaller** |
| **EventStore Ring Eviction (`backend/engine/event_store.py::_evict_event_internal`)** | Evicting past `max_events` deleted `_events[oldest_id]` only, permanently leaking zombie `event_id` sets inside `_indexes` and `_token_index` | Extracted `_evict_event_internal(oldest_id)` purging `_events`, `_event_sort_key`, `_indexes`, and `_token_index` buckets + lazy `_timeline` compaction | `max_events=2000`, `6,000` ingested -> **`6,000` host refs / `36,000` token refs leaked** | `max_events=2000`, `6,000` ingested -> **`2,000` host refs / `12,000` token refs** (**0 zombie leaks**) |
| **EventStore Query Sort (`backend/engine/event_store.py::query_events`)** | Rebuilt `{item[1]: idx for idx, item in enumerate(self._timeline)}` (`20,000+` entry temporary dict) on every single filtered query | Maintained incremental `self._event_sort_key[event_id]`, sorting matched candidate IDs strictly in `O(K log K)` | `949.38 KB` temp allocation per query (`31.527 ms`) | **`67.88 KB`** temp allocation per query (`0.053 ms`) — **14x lower GC churn / 594.8x faster** |
| **1,000,000 Event Sustained Rolling Stress** | `list.pop(0)` + unbounded set growth degraded throughput and grew RAM monotonically | `O(1)` insertion-ordered eviction + amortized lazy `_timeline` compaction + `deque` EPS window | Unfeasible under prior `O(M)` `list.pop(0)` | **`1,000,000` processed in `56.34s` (`17,750.9 EPS`)**; `20,000` active slots retained; RSS stabilized `249.06 -> 251.80 MB` (`+2.74 MB` over waves 51..500) |
| **DFIR Vault Upload (`backend/dfir/evidence_service.py`)** | Whole-file buffering risks OOM on large forensic images | `64KB` chunked streaming read/write directly to `0o444` read-only file vault up to `100 MB` | `O(file_size)` RAM | **`O(1)` (`64 KB` buffer)** verified in pytest |

## 2. Honest Memory Scope Caveat
- Single-host `EventStore` benchmarks reflect process RSS and Python `tracemalloc` over the documented sample workloads (`1k`, `10k`, `100k`, and bounded `1M` ring). Note that external OS kernel file cache and browser DOM heap under multi-hour interactive sessions remain environmental/manual factors outside Python unit telemetry.
