# CyberShark Defense — Known Limitations & External Blockers (Honest Disclosure)

CyberShark Defense strictly distinguishes verified local capabilities from external dependencies unavailable in an offline or unconfigured environment.

## 1. External Infrastructure Blockers (`BLOCKED` — Non-Local Dependencies)
1. **Live Wazuh Engine (`:55000`) & OpenSearch Indexer (`:9200`):**
   - **Status:** `BLOCKED` in the local offline test/dev sandbox (endpoints not running in sandbox).
   - **Behavior:** API routes (`/system-health`, `/forwarders/engine/overview`, `/vulnerabilities/live`, `/posture/sca/{agent_id}`, `/dfir/graph`, `/soar/actions/{id}/verify-outcome`) explicitly report `engine_connected: false` / `indexer_connected: false` with diagnostic error details and never fabricate fake data.
   - **Resolution:** Provision containers via `docker-compose.yml` or follow `docs/LIVE_DEPLOYMENT_AND_VERIFICATION_RUNBOOK.md`, then execute `pytest -v -m live_engine tests/test_cybershark_full_production_e2e.py`.
2. **External Paid Cloud AI Providers (OpenAI, Gemini, Anthropic APIs):**
   - **Status:** `BLOCKED` in the offline sandbox due to missing tenant API keys and blocked internet egress.
   - **Behavior:** Health checks honestly report `UNCONFIGURED` / `OFFLINE`, and `ai_providers.py` seamlessly falls back to `local` grounded synthesis so SIEM/SOC workflows continue uninterrupted.
3. **Cloud / SaaS Connectors (AWS S3/CloudTrail, Azure Event Hub, GCP Pub/Sub, M365, Google Workspace, WinRM WEC):**
   - **Status:** `BLOCKED` unless the operator supplies cloud SDK packages (`boto3`, `azure-eventhub`, `google-cloud-pubsub`, `pywinrm`) and valid external endpoint/tenant credentials.
   - **Behavior:** Listed transparently as `BLOCKED` or `REQUIRES_CREDENTIALS` in `GET /api/v1/connectors/catalog`, and `/connectors/{id}/sync` returns `status: "BLOCKED"` rather than faking cloud polling.
4. **Offline Pip PyPI Install in `test_installer_and_enrollment.py`:**
   - **Status:** `BLOCKED` for live PyPI download in the network-isolated sandbox (fails at `pip install` DNS resolution).
   - **Mitigation Applied:** Added `-WheelhouseDir` parameter to `deploy/installers/install.ps1` for offline air-gapped wheel installations, and fixed headless PowerShell `ReadConsoleOutput 0x5` crashes across all Windows installer templates.

## 2. Architectural Limitations (Addressed in Phase 3 Scale Roadmap)
- **Single-Node SQLite & In-Memory `EventStore`:** Suitable for single-tenant labs, PoCs, and small SOCs; production MSSP scale (>50 concurrent analysts / >5k EPS) requires external PostgreSQL 15+, Redis Streams, and OpenSearch Indexer containers.
- **Automated Quarantine/AV Binary Scanning:** Internal SOC chat file attachments currently enforce size limits, extension allowlists/denylists, and magic-byte header detection (`MZ` / `\x7fELF`) rather than external AV engine scanning.
- **In-Process `BackgroundTasks` Report Worker:** Async report generation runs cleanly in FastAPI's worker loop; multi-replica HA deployments should move worker execution onto Redis/Celery queues.
