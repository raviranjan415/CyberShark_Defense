# CyberShark Defense — Phase 3 Architecture & Production Scale Handoff

With Phase 2 feature sets implemented, hardened, and verified locally, Phase 3 transitions CyberShark Defense from single-node lab validation into distributed production MSSP operations.

## 1. Phase 3 Readiness Summary
- **Local Core Platform Ready:** All Phase 1–2 security, AI gating, CSQL v2, 9-state IR, read-only DFIR vault, bounded graph, reporting, internal chat, RBAC + temporary grants, SOAR kill-switch/DAG, MCP (18 tools), and SOC performance APIs compile and pass automated test suites.
- **External Dependencies Remaining for Live Production Certification:**
  1. Provision external **CyberShark Engine (`:55000`)** + **OpenSearch Indexer (`:9200`)** (`docker-compose.yml` or `scripts/setup_cybershark_engine.ps1/.sh`) and execute `pytest -v -m live_engine tests/test_cybershark_full_production_e2e.py`.
  2. Switch `DATABASE_URL` to managed **PostgreSQL 15+** and enable `REDIS_ENABLED=true` + `OPENSEARCH_ENABLED=true`.
  3. Supply valid tenant LLM API keys (`OPENAI` / `GEMINI` / `ANTHROPIC`) or dedicated `Ollama` cluster in Settings -> AI Providers.
  4. Configure PyPI mirror / wheelhouse archive if enrolling endpoints inside air-gapped networks (`install.ps1 -WheelhouseDir`).

## 2. Recommended Phase 3 Engineering Milestones
1. **Live Multi-Endpoint Telemetry Certification:** Enroll Windows 11 + Ubuntu endpoints against live Engine `:55000` and OpenSearch `:9200`, validating real Syscollector/FIM/SCA/Vulnerability flows and Active Response `firewall-drop` rollback.
2. **Distributed Worker Queue:** Move async report generation (`BackgroundTasks`) and alert correlation polling onto Redis Streams / Celery workers for multi-replica horizontal scaling.
3. **Production Holdout Calibration:** Populate tenant-specific labeled `holdout` datasets across 30 days of benign vs real attack telemetry to calibrate ML alert fatigue thresholds and verify model drift alerts.
4. **TLS, Secret Vault & WAF Hardening:** Configure TLS termination, PostgreSQL read replicas, HashiCorp Vault / AWS KMS key wrapping for `JWT_SECRET` and AI/connector secrets, and external AV scanning on chat attachments.
