# Performance & Scalability Benchmark Measurements (Section 9)

| Benchmark Workload | Sample / Concurrency | Measured Result | Error Count |
|---|---|---|---|
| API Health (`GET /health`) | 30 requests | p50 `22.44 ms`, p95 `35.23 ms`, max `41.06 ms` | 0 |
| Events API (`GET /events?limit=20`) | 25 requests | p50 `54.3 ms`, p95 `69.89 ms`, max `87.66 ms` | 0 |
| CSQL Query (`POST /search/query`) | 25 requests | p50 `84.91 ms`, p95 `104.36 ms`, max `138.74 ms` | 0 |
| Concurrent Authenticated Clients | 10 / 100 / 250 parallel | 10/10 (`61.4 RPS`), 100/100 (`64.8 RPS`), 250/250 in `3.92s` (`63.7 RPS`) | 0 |
| Burst Ingestion (`10,000` events) | 100 batches × 100 events | Completed in `11.52 s` (`868.2 EPS` sustained loopback) | 0 |
| Storage Growth on `10,000` Events | Staging SQLite + JSONL | DB grew `+4436.0 KB` (total `12.0 MB`); JSONL grew `+18.98 MB` | - |
| CSQL Stats Query at >10k Events | 15 requests (`stats count by source`) | p50 `1932.36 ms`, p95 `2205.09 ms` | 0 |
| Clean Installed Production Boot | Fresh ZIP extraction (`run_local.py`) | Cold boot `2.84 s`, Restart `2.32 s`, CSQL `37.33 ms` | 0 |

*Note on Scope:* Benchmarks executed on local Windows loopback with SQLite + JSONL store; external multi-node OpenSearch (`:9200`) / PostgreSQL (`:5432`) / 100k–1M cluster benchmarks require dedicated multi-node staging hardware (`UNTESTED` at distributed cluster scale).
