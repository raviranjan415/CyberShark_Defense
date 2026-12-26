# CSQL Search Verification Matrix (B07)

- **Streaming Pipe Commands (`qa_wave2_full.py`):**
  - `| stats count by host` -> `[{"host": "WIN-WAVE2-HOST", "count": 61}]`
  - `| top 5 source` -> exact frequency & percentage ranking (`B04-DiskBuffer-Test` 98.36%, `Windows` 1.64%)
  - `| timechart span=1h count` -> valid time buckets returned
- **Edge & Error Cases:**
  - Zero-hit search -> `HTTP 200` with `0` rows (no crash or mock fallback)
  - Invalid syntax (`search (((`) -> `HTTP 400` deterministic syntax rejection
  - CSV Export (`GET /api/v1/search/export?format=csv`) -> `HTTP 200` (`SEARCH_RESULTS_EXPORTED` audited)
- **Measured Live Staging Search Latencies:** `p50=84.91 ms`, `p95=104.36 ms`, `max=138.74 ms` (0 errors). At >10k events in SQLite/JSONL store: `p50=1932.36 ms`.
