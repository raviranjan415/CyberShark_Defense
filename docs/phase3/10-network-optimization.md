# CyberShark Defense — Network Bandwidth Optimization Report

## 1. Forwarder-to-Receiver Transport Optimizations
1. **Thresholded Gzip Batch Compression (`cybershark_forwarder/client.py`, `backend/main.py::GzipRequestMiddleware`):**
   - `ForwarderHTTPClient.send_events` inspects serialized batch payload size (`compression_enabled=True`, `compression_min_bytes=1024`). When >= threshold and compressed output shrinks wire size, it attaches `Content-Encoding: gzip` (`compresslevel=6`).
   - FastAPI `GzipRequestMiddleware` safely decompresses inbound compressed streams chunk-by-chunk with strict bounded inflation guards (`MAX_EVENT_PAYLOAD_BYTES + 65536`), immediately rejecting zip bombs with `HTTP 413`.
2. **Decoupled Connection Pools & Jittered Exponential Backoff:**
   - Separate keepalive HTTPX pools for heartbeat (`_hb_client`) and batch upload (`client`) eliminate socket stalls without losing keepalive reuse.
   - `_apply_backoff()` applies `0.8x–1.2x` jitter up to `60.0s` (`_stop_event.wait`) so stalled outages neither hammer the gateway nor block shutdown.
3. **Byte-Budgeted Streaming Batch Retrieval & Tracing:**
   - `max_batch_bytes` (`1 MB` default) caps oversized single HTTP frames; `X-Request-ID` / `X-Trace-ID` request tracing adds `< 40 bytes` per request.

## 2. Empirical Wire Savings (Measured Before vs. After)

| Workload (Real Protocol v2 Envelope + Security Payloads) | Uncompressed Raw Bytes | Gzipped Wire Bytes | Compression Ratio | Bandwidth Reduction | Latency (Ingest -> Search) |
| --- | --- | --- | --- | --- | --- |
| `10` SSH Log Events (`benchmark_phase3.py`) | `2,812 B` (`281.2 B/evt`) | `460 B` (`46.0 B/evt`) | `0.1636` | **`83.6%`** | `41.12 ms` ingest / `11.64 ms` search |
| `100` Auth Log Events (`after_metrics.json`) | `33,490 B` (`334.9 B/evt`) | `1,030 B` (`10.3 B/evt`) | `0.0308` | **`96.9%`** | `90.30 ms` ingest / `8.32 ms` search |
| `500` SSH Log Events (`benchmark_phase3.py`) | `140,833 B` (`281.7 B/evt`) | `8,662 B` (`17.3 B/evt`) | `0.0615` | **`93.8%`** | `428.13 ms` ingest / `9.11 ms` search |
| `1,000` SSH Log Events (`benchmark_phase3.py`) | `283,668 B` (`283.7 B/evt`) | `17,257 B` (`17.3 B/evt`) | `0.0608` | **`93.9%`** | `496.78 ms` ingest / `8.78 ms` search |

*(High compression ratios `93%–97%` reflect repetitive structured security headers/hosts within multi-event batches; heterogeneous plaintext payloads typically yield lower `~60%–75%` compression and automatically fall back to raw JSON if `len(compressed) >= len(raw)`.)*

## 3. Daily & Monthly Bandwidth Projections (Calculated from Observed Bytes)
At `10 EPS` average endpoint rate (`864,000 events/day`, `~280 B` raw vs `~35–70 B` conservative real mixed gzipped telemetry):
- **Uncompressed Estimate:** `864,000 * 280 B ≈ 241.9 MB/day` (`~7.26 GB/month` per noisy server)
- **Gzipped Estimate (conservative 75% reduction):** `~60.5 MB/day` (`~1.81 GB/month` per noisy server)
- **AI / Search Savings:** `redact_for_ai` + `AIResponseCacheModel` prevents raw telemetry flooding to LLMs (`0 B` outbound on cache hit); cursor pagination (`pageSize=25` = `2,096 bytes`) bounds dashboard/UI payload size.

## 4. WAN Latency & Throttling Caveat
Real multi-region WAN packet loss / TLS handshake RTT variation was not simulated on a WAN emulator; compression threshold and backoff parameters are configurable via `.env` (`CYBERSHARK_COMPRESSION_MIN_BYTES`, `CYBERSHARK_IDLE_HEARTBEAT_INTERVAL`).
