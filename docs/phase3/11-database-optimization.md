# CyberShark Defense — Database & Storage Optimization Report

## 1. Concurrency & Pool Tuning (`backend/database/session.py`)
- **Critical Concurrency Defect Fixed:** SQLAlchemy's default `QueuePool` (`pool_size=5, max_overflow=10` = `15` total connections) suffered immediate pool exhaustion/deadlock at **50 concurrent users** (`TimeoutError`, `100%` error rate, `p95 = 15,028.66 ms`) when AnyIO worker threads held request sessions alongside internal `SessionLocal()` helpers.
- **Applied Optimization:** Increased default pool bounds cleanly (`pool_size=64`, `max_overflow=128`, `pool_timeout=15`, configurable via `CYBERSHARK_DB_POOL_SIZE` / `CYBERSHARK_DB_MAX_OVERFLOW`) alongside SQLite WAL pragmas (`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=30000`, `PRAGMA cache_size=-16000`).
- **Measured Result:** Under subsequent load testing, **`50`, `100`, and `250` concurrent users completed `1,000` mixed requests with `0` errors (`0.0%` error rate)**.

## 2. Versioned Migrations & Composite Indexes (`2026.12.24.003`)
`backend/database/migrations/runner.py` applies idempotent additive columns (`ForwarderModel` 7 lifecycle timestamps) and composite query indexes without dropping or locking user tables:
- `ix_alerts_org_ts` (`alerts(org_id, timestamp)`) & `ix_alerts_org_status` (`alerts(org_id, status)`)
- `ix_incidents_org_status_created` (`incidents(org_id, status, created_at)`) — eliminates full table scans in `_correlate_into_incident`
- `ix_forwarder_receipts_org_fwd_created` (`forwarder_receipts(org_id, forwarder_id, created_at)`) — accelerates Protocol v2 receipt verification & `/reconcile`
- `ix_pending_detections_due_attempts` (`pending_detections(due_at, attempts)`)
- `ix_audit_org_ts` (`audit_entries(org_id, timestamp)`) — accelerates `/audit/verify` sequential hash validation
- `ix_forwarders_status` (`forwarders(status)`)

## 3. Data Retention & Storage Sizing Formula (Calculated Estimates)
Separate storage policies govern raw uploads (`cybershark-uploads-*`), active EventStore/logs (`cybershark-logs-*` -> archived via `POST /api/v1/system-health/retention/enforce` to SHA-256 `./archives/`), SQLite/PostgreSQL relational incident/audit records, and `0o444` immutable DFIR vault artifacts (`data/evidence_vault/`).

Formula:
$$\text{Raw GB / day} = \frac{\text{EPS} \times \text{Avg Event Bytes} \times 86400}{1,000,000,000}$$

Using measured canonical JSON event size (`~335 B` / event from benchmark fixtures):
- **100 EPS Pilot Profile:** Raw = `(100 * 335 * 86400) / 1e9 ≈ 2.89 GB/day` (`~260 GB` for 90 days raw JSONL; **~35–45 GB/90 days** with gzip archival/OpenSearch Lucene `best_compression` + 10–15% headroom for PostgreSQL/evidence/backups).
- **1,000 EPS Enterprise Profile:** Raw = `~28.9 GB/day` (`~2.6 TB` raw 90-day; **~450–650 GB** compressed OpenSearch shards + DB + 20% headroom; double primary shard storage if `number_of_replicas: 1` HA is enabled).
*(All daily/monthly multi-day sizing figures above are derived engineering estimates from observed single-event sizes, not multi-month production volume measurements.)*
