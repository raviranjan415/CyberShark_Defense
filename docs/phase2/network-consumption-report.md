# CyberShark Defense — Network Consumption & Payload Report

Payload byte sizes and response latencies below were directly measured over FastAPI `TestClient` (uncompressed JSON wire payload) using `profile_and_inventory.py`.

## 1. Measured Endpoint Wire Payloads

| Endpoint | HTTP Status | Uncompressed JSON Size | Observed Latency | Efficiency Control |
| --- | --- | --- | --- | --- |
| `GET /api/v1/dashboard/metrics` | 200 | `2,470 bytes` | `411.35 ms` | Pre-aggregated counters + embedded `socPerformance` summary |
| `GET /api/v1/dashboard/soc-performance` | 200 | `1,840 bytes` | `59.35 ms` | Single-pass tenant aggregation + documented formulas |
| `GET /api/v1/connectors/catalog` | 200 | `6,718 bytes` | `29.69 ms` | Static metadata table for 16 enterprise adapters |
| `GET /api/v1/reports/catalog` | 200 | `2,696 bytes` | `19.35 ms` | Static 18-template metadata catalog |
| `GET /api/v1/ai/providers` | 200 | `570 bytes` | `24.04 ms` | Encrypted secrets never emitted over wire (`hasApiKey` bool only) |
| `GET /api/v1/ai/performance` | 200 | `1,487 bytes` | `27.30 ms` | Server-side confusion matrix counts instead of shipping sample rows |
| `GET /api/v1/dfir/graph?maxNodes=50&includeLive=false` | 200 | `1,046 bytes` | `160.57 ms` | Bounded `maxNodes`/`maxEdges`/`maxDepth` traversal prevents multi-MB graph bloat |
| `POST /api/v1/search/execute` (`pageSize=25`) | 200 | `2,096 bytes` | `26.87 ms` | Cursor pagination (`nextCursor`, `pageSize`) avoids fetching thousands of events per scroll |

## 2. Network-Saving Architectural Guards
- **AI Telemetry Minimization:** Raw events are never streamed wholesale to external LLMs; only minimal aggregated incident context redacted via `redact_for_ai` is dispatched, backed by expiring `AIResponseCacheModel` hits (`0 bytes` outbound on cache hit).
- **MCP Tool Response Cap:** `cybershark_mcp/server.py` enforces `MAX_RESULT_CHARS = 60,000` and sliding-window rate limits (`120 RPM` default).
- **Chat Cursor Recovery & Idempotency:** `GET /collaboration/channels/{id}/messages?since=...` fetches only incremental deltas on reconnect rather than reloading full chat logs.
- **Telemetry Batching & Forwarder Disk Spool:** `cybershark_forwarder/buffer.py` spools events locally on disk during outages and drains in bounded batches cleanly on reconnect.
