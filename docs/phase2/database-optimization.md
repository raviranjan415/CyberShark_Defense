# CyberShark Defense — Database Optimization & Migration Report

## 1. Concurrency & SQLite WAL Tuning (`backend/database/session.py`)
Configured SQLite engine `connect` listeners for every pooled connection:
- `PRAGMA journal_mode=WAL` — permits concurrent readers alongside an active writer without locking out SOC queries.
- `PRAGMA synchronous=NORMAL` — reduces fsync stalls safely under WAL mode.
- `PRAGMA busy_timeout=30000` — waits up to 30 seconds instead of throwing immediate `SQLITE_BUSY`.
- `PRAGMA cache_size=-16000` — allocates a 16MB page cache per connection.

## 2. Additive Versioned Schema Migrations (`backend/database/migrations/runner.py`)
- Current migration version: `2026.12.24.002` (`run_pending_migrations(engine)` executed cleanly at FastAPI startup in `backend/main.py` and in `tests/conftest.py`).
- Strictly additive `ALTER TABLE` / `CREATE TABLE` operations preserve 100% of existing Phase 1 organizations, users, forwarders, alerts, incidents, evidence, and audit records across both SQLite and PostgreSQL:
  - **Extended Existing Tables:** `incidents` (`assigned_team`, `comments_json`, `checklist_json`, `ownership_history_json`, `merged_into_id`, `merged_from_ids_json`, `reopened_count`, `reopened_reason`), `evidence_items` (`storage_backend`, `storage_location`, `original_filename`, `media_type`, `file_size_bytes`, `is_read_only`), `soar_actions` (`idempotency_key`, `playbook_id`, `playbook_version`, `parameters_json`, `approval_binding_hash`, `approval_expires_at`, `supervisor_approved_by`, `verification_status`, `verified_at`, `compensation_status`), `reports` (`version`, `review_status`, `reviewed_by`, `reviewed_at`, `job_status`, `progress_pct`, `case_snapshot_json`, `evidence_manifest_json`), `chat_channels`, `chat_messages`, and `triage_reviews`.
  - **New Additive Tables (11):** `ai_provider_configs`, `ai_usage_metrics`, `ai_response_cache`, `evaluation_samples`, `temporary_access_grants`, `playbook_definitions`, `soar_emergency_stops`, `evidence_access_links`, `graph_annotations`, `chat_presence`, and `notification_preferences`.
- **Indexed Access Paths:** Tenant boundary columns (`org_id`), timestamps (`created_at`, `expires_at`), channel IDs (`channel_id`), client idempotency keys (`client_message_id`), and grouping keys (`grouping_key`) carry explicit database indexes.

## 3. Foreign Key Integrity Strategy
- Multi-tenant ownership validation and cross-table references are enforced explicitly in application services (`verify_tenant_access`) rather than SQLite `PRAGMA foreign_keys=ON` to preserve backward compatibility with standalone audit/SOAR fixture IDs used across existing regression tests.
