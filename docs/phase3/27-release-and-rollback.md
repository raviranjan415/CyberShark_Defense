# CyberShark Defense — Release Versioning & Rollback Runbook

## 1. Release Identification
- **Product Release:** CyberShark Defense AI — Phase 3 Verified Enterprise Baseline (`v1.0.0`, Forwarder `v2.2.0`, MCP `v2.0.0`, DB Migration `2026.12.24.003`)
- **Pre-Phase-3 Checkpoint Artifacts:** `docs/phase3/artifacts/pre_phase3_baseline_manifest.json` & `docs/phase3/artifacts/cybershark_pre_phase3_backup.db`

## 2. Non-Destructive Additive Migration Guarantees
- Schema version `2026.12.24.003` (`backend/database/migrations/runner.py`) only adds nullable forwarder lifecycle timestamp columns and idempotent composite `CREATE INDEX IF NOT EXISTS` statements (`ix_alerts_org_ts`, `ix_incidents_org_status_created`, `ix_forwarder_receipts_org_fwd_created`, `ix_pending_detections_due_attempts`, `ix_audit_org_ts`). Zero Phase 1/2 columns were dropped or renamed.

## 3. Instant Operational Emergency Controls (Zero Code Deploy Required)
1. **Freeze All Live SOAR Automation:** `POST /api/v1/soar/emergency-stop` (`{"active": true, "reason": "..."}`) locks all live containment actions immediately with `HTTP 423`.
2. **Revert AI Inference to Local Mode:** Set `AI_REPORT_PROVIDER=grounded_local` / `TRIAGE_PROVIDER=off` in `.env` or disable remote providers via `ai_provider_configs`.
3. **Revoke Compromised Forwarders / Temporary Access Grants:** Revoke forwarder tokens via `/forwarders/{id}/revoke` (`HTTP 403`) or revoke temporary grants via `/users/{id}/temporary-access/{grant_id}/revoke`.
4. **Disable Batch Compression on Legacy Networks:** Set `CYBERSHARK_COMPRESSION_ENABLED=false` on the endpoint forwarder (`ForwarderConfig`) — server handles uncompressed and gzip streams transparently.

## 4. Full Software & Database Rollback Procedure
1. Stop running services cleanly (`Ctrl+C` / `systemctl stop`).
2. Back up current database + `data/events.jsonl` + `data/evidence_vault/` + `.env`.
3. Restore pre-Phase-3 snapshot if database rollback is strictly required (`docs/phase3/artifacts/cybershark_pre_phase3_backup.db` -> verify SHA-256 or `PRAGMA integrity_check`). Because Phase 3 schema additions are nullable/additive, Phase 2 code also reads the upgraded schema cleanly without downgrading SQLite files.
4. Rebuild frontend (`npm ci && npm run build`) and run verification smoke (`pytest tests/test_baseline_security_and_p1.py tests/test_phase2_chat_soar_mcp_connectors.py`).
