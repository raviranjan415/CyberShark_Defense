# CyberShark Defense — Administrator Operations Guide

## 1. Organization & Multi-Tenant Management
- **Create Organization (`SUPER_ADMIN`):** Navigate to Admin / Organizations or call `POST /api/v1/organizations` with unique `name`, `slug`, `domain`, and `plan`. Every organization maintains isolated forwarders, users, events, alerts, incidents, DFIR vault folders (`data/evidence_vault/{org_id}/`), AI configs, and audit chains.
- **Role Assignment & Temporary Access Grants:**
  - `12` canonical roles enforced across `backend/api/deps.py` (`SUPER_ADMIN`, `PLATFORM_ADMINISTRATOR`, `ORG_ADMIN`, `SECURITY_ADMINISTRATOR`, `SOC_MANAGER`, `DETECTION_ENGINEER`, `THREAT_HUNTER`, `INCIDENT_RESPONDER` / `INCIDENT_RESPONSE_MANAGER`, `L3_ANALYST`, `L2_ANALYST`, `L1_ANALYST`, `AUDITOR`, `EMPLOYEE`).
  - Administrators can apply time-bound expiring privilege grants (`TemporaryAccessModal.tsx` -> `POST /api/v1/users/{id}/temporary-access`) and revoke immediately without touching role defaults.
  - Every permission change logs an audit entry and supports rollback across the last 30 history records.

## 2. Credential Rotation & Endpoint Lifecycle Controls
- **Forwarder Secret Rotation:** Click **Rotate** on an enrolled `FWD-*` endpoint (`POST /api/v1/forwarders/{id}/rotate-token`). Update `secret_token` inside protected `forwarder_state.json` on the endpoint and restart the service. Old secrets fail immediately (`HTTP 401/403`).
- **Suspend vs. Revoke:** Use **Suspend** during temporary maintenance (retains credential/bookmarks while blocking ingest with `HTTP 403`); use **Revoke** on compromised or retired hosts.
- **Source Coverage Monitoring:** Open **Forwarders Management -> Log Coverage** (`PUT /api/v1/collection-health/{id}/expectation`) to configure `expected_minutes` per source (`Windows/Security`, `Linux/journald`, `File/...`). Missing deliveries raise `SILENT`/`DELAYED` visibility alerts even when heartbeats succeed.

## 3. Backup, Staging Rehearsal, Retention & Diagnostics
- **Create Snapshot Backup:** In **System Health -> Disaster Recovery**, click **Create Snapshot Backup** (`POST /api/v1/system-health/backup`) to generate an online SQLite WAL snapshot + `events.jsonl` copy with SHA-256 `manifest.json`.
- **Run Staging DR Rehearsal:** Click **Verify DR** (`POST /api/v1/system-health/restore/verify`) to test integrity (`PRAGMA integrity_check`), SHA-256 checksums, record counts, and RTO without altering live databases.
- **Enforce Retention:** Call `POST /api/v1/system-health/retention/enforce` (`retentionDays`) to move aged `EventStore` entries into `./archives/` with SHA-256 manifests.
- **Support Diagnostic Bundle:** Click **Export Redacted Diagnostics** (`GET /api/v1/system-health/diagnostic-bundle`) to download system/schema/queue diagnostics stripped of API keys, passwords, and PII.
- **Prometheus Monitoring:** Point Prometheus scrapers at `GET /metrics` (`cybershark_events_indexed_total`, `cybershark_ingestion_eps`, `cybershark_pending_detections`, `cybershark_dlq_events`, `cybershark_process_rss_bytes`, `cybershark_http_requests_total`, `cybershark_http_latency_ms_sum`).
