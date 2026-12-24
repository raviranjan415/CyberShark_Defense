# CyberShark Defense — Known Limitations & Scope Disclosures

All items below are intentionally reported without minimizing risks so engineering leadership can make informed release decisions.

## 1. Environmental External Blockers (`BLOCKED` in Offline Sandbox)
1. **External Wazuh Engine (`:55000`) & OpenSearch Indexer (`:9200`):** Absent in the sandbox; `@pytest.mark.live_engine` cleanly skipped (`70` client functions in `wazuh_client.py` / `opensearch.py` verified via fixtures only).
2. **External Paid Cloud AI APIs (OpenAI, Gemini, Anthropic):** Unreachable without live keys & egress (`local` grounded synthesis handles offline operation cleanly).
3. **Cloud / SaaS Connectors (`AWS S3/CloudTrail`, `Azure Event Hub`, `GCP Pub/Sub`, `M365`, `Google Workspace`, `WinRM WEC`):** Require operator-installed SDK packages and credentials; transparently report `BLOCKED`.
4. **Fresh Windows PowerShell Installer Dependency Step:** `test_windows_install_ps1_checksum_mismatch_and_fresh_powershell_e2e` fails at `pip install httpx==0.28.1` offline due to blocked `pypi.org` DNS (mitigated with `-WheelhouseDir` support for air-gapped networks).

## 2. Architectural & Verification Boundaries (`PARTIAL` / `UNTESTED`)
1. **Single-Process SQLite Scale Ceiling:** `250` concurrent users completed `1,000` mixed requests with `0%` errors on 1 Uvicorn worker (`p95 = 4.69s`), exceeding the `<= 2s` search p95 target under heavy concurrent saturation; `500`, `1,000`, and `2,000` user stages remain `NOT TESTED` and require Nginx + multi-worker FastAPI + PostgreSQL 16 + OpenSearch.
2. **Linux Installer & 60-Minute Physical Multi-Machine Endurance:** `deploy/installers/install.sh` bash path and 60-minute physical dual-host LAN/WAN TLS telemetry endurance runs were not executed inside this single-host Windows sandbox.
3. **External Antivirus Scanning & Object Vault Immutability:** Internal SOC chat attachment screening uses extension allow/denylists, size bounds, and `MZ`/`\x7fELF` header checks rather than an external AV daemon; enterprise DFIR vaults should also mount S3 Object Lock or WORM volumes.
4. **Noisy-Neighbor Weighted Ingestion QoS:** Tenant data isolation (`org_id`) is enforced strictly, while per-tenant weighted ingestion priority queues on shared workers await Profile C Redis Streams consumer groups.
5. **Interactive Browser DOM E2E Automation:** All `45` React page files compiled cleanly (`tsc=0`, `vite=0`) and were audited for zero mock fallbacks, but full automated Playwright click verification across every Phase 3 modal remains manual/partial.
