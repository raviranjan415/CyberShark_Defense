# CyberShark Defense — Phase 2 Rollback & Recovery Guide

All Phase 2 changes were engineered additively so operational deployments can roll back cleanly without corrupting Phase 1 database records or losing ingested evidence.

## 1. Non-Destructive Database Design
- **Strictly Additive Migrations (`2026.12.24.002`):** Phase 2 added new columns with nullable defaults and 11 new tables without renaming, dropping, or altering the semantics of any Phase 1 columns or user passwords.
- **Preserved Auth & Tenant Integrity:** Existing `users`, `sessions`, `organizations`, `forwarders`, `alerts`, `incidents`, `evidence_items`, and `audit_entries` remain 100% compatible with Phase 1 queries.

## 2. Runtime Feature Controls (Instant Operational Rollback Without Code Revert)
1. **Halt All Live SOAR Containment Immediately:**
   - Call `POST /api/v1/soar/emergency-stop` with `{"active": true, "reason": "Emergency containment rollback"}` (or click **Emergency Stop** in Playbooks UI). This locks all new SOAR requests, DAG runs, and approvals (`HTTP 423`).
2. **Revert AI Providers to Local Grounded Mode:**
   - Set `AI_REPORT_PROVIDER="grounded_local"` in `.env` and disable external entries in `ai_provider_configs` (`is_enabled = false`) via `PATCH /api/v1/ai/providers/{id}`. Zero external telemetry leaves the host.
3. **Revoke Expiring Elevated Permissions:**
   - Call `POST /api/v1/users/{user_id}/temporary-access/{grant_id}/revoke` or wait for automatic UTC `expires_at` expiry.
4. **Revoke Unconsumed Evidence Download Tokens:**
   - Expire/revoke links or lock down `VIEW_PROVENANCE` role access; vaulted files remain immutable in read-only mode (`0o444`) inside `data/evidence_vault/`.

## 3. Code & Schema Rollback Procedure
1. Stop running FastAPI/Vite services and back up `cybershark.db`, `data/evidence_vault/`, and `.env`.
2. Check out the verified Phase 1 / Pilot V3 commit/snapshot (`git checkout <phase1_tag>`). Because all Phase 2 SQLite/PostgreSQL schema additions are additive columns/tables, existing Phase 1 models read the database without conflict.
3. Run `npm install && npm run build` to restore Phase 1 static frontend assets.
4. Start the backend server and run `pytest tests/test_baseline_security_and_p1.py tests/test_rbac_and_lockout.py` to confirm Phase 1 baseline integrity.
