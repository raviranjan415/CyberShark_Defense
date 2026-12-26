# CyberShark Defense — GitHub Pre-Push Diff & Hygiene Review

**Repository:** `CyberShark_Defense`  
**Current Branch:** `main`  
**Local Checkpoint Commit:** `4a782971cd065a971dce36a44d33c945a213fc93`  
**Remote Tracking:** `origin/main` @ `517a4ee90b1f2187a0a38c79e8811a8d887f265d`  
**Push Status:** **NOT PUSHED** (`0` staged changes; waiting for explicit user authorization before committing or pushing).

---

## 1. Current Workspace Inventory (`git status -s`)

- **Staged Files:** `0`
- **Modified Tracked Files (`72` files, `+5,554 / -576` lines):**
  - **Backend API & Engine:** `.github/workflows/ci.yml`, `backend/api/deps.py`, `backend/api/routers/{agents,ai,analyst_playbooks,assets,audit,auth,collaboration,detections,events,evidence,forwarders,incidents,investigations,mitre,organizations,reports,search,soar,system_health,threats,users}.py`, `backend/database/{migrations/runner,models,session}.py`, `backend/dfir/{mitre_service,orchestrator}.py`, `backend/engine/{ai_evaluation,audit_logger,csql_engine,detection_engine,escalation_engine,event_store,incident_lifecycle,investigation_orchestrator,soar_engine,triage}.py`, `backend/main.py`
  - **Forwarder Agents & Installers:** `cybershark_forwarder/buffer.py`, `cybershark_forwarder/collectors/{file_tailer,windows_event_collector}.py`, `deploy/installers/install.ps1`, `requirements.txt`
  - **Frontend UI & Services:** `src/app/App.tsx`, `src/components/ai/AIInvestigationCard.tsx`, `src/components/layout/{AppShell,Sidebar}.tsx`, `src/components/phase2/AIPerformanceAndProvidersPanel.tsx`, `src/pages/{ai-search/AISearchPage,ai-soar/AISoarPage,assets/AssetDetailsPage,audit/AuditPage,detection-engineering/DetectionEngineeringPage,landing/LandingPage,logs/LogsExplorerPage,playbooks/PlaybooksPage,reports/ReportsPage,search/SearchAndReportingPage,users/AccessEditor}.tsx`, `src/routes/{AppRoutes,RBACRoute}.tsx`, `src/services/api/{ai,audit,client,engine,search,soar}.ts`, `src/services/websocket/socketService.ts`, `src/store/authStore.ts`, `src/types/index.ts`
  - **Tests:** `tests/test_remediation_phase_8.py`

- **New Source, Test & Documentation Files Safe to Commit:**
  - `backend/dfir/frameworks_catalog.py`
  - `backend/engine/{compliance_catalog,cti_sync,dataset_hub,ml_detector,playbook_orchestrator,scheduler,sigma_compiler}.py`
  - `src/components/soar/PlaybookExecutionWorkbench.tsx`
  - `requirements-dev.txt`
  - `tests/{test_cti_and_mitre_sync,test_master_qa_remediation,test_ml_and_dataset_pipeline,test_tasks_7_8_9_retention_escalation_mfa}.py`
  - `CYBERSHARK_BETA_TESTING_PROGRESS.md`
  - `docs/qa/*.md`, `docs/qa/*.csv`, `docs/qa/*.json` *(screenshots optional — exclude heavy PNGs if keeping repo compact)*

---

## 2. CRITICAL EXCLUSIONS — Do NOT Stage or Push These Runtime / Temp Folders

The following **untracked paths currently on disk MUST NOT be staged or pushed**:

1. **`test_cybershark.db-*` (if generated) / `*.db-shm` / `*.db-wal`** — SQLite WAL/SHM journal sidecars left over from pytest runs.
2. **`data/chat_attachments/ORG-P2C-*` & `data/chat_attachments/_quarantine/ORG-P2C-*`** — Pytest ephemeral org uploads (`159D80`, `3A5ED5`, `3DC8F4`, `79CB3D`, `7B16B4`, `96D882`, `A08C95`, `E58276`, `FCA388`).
3. **`data/evidence_vault/ORG-*`** — Pytest ephemeral evidence bundles (`31149B15`, `3A064CC2`, `5A88D1DF`, `5F90FB5F`, `70673239`, `9280EA33`, `BECC1B5E`, `ECB29CE0`, `FE7A8551`).
4. **`data/datasets/`** — Downloaded real OTRF (23 ZIPs, `2.83 MB`) & Splunk BOTS v1 (`5` JSON.gz + content ZIP, `10.23 MB`). Downloadable cleanly on demand via `dataset_hub.py` rather than committing raw corpora to Git.
5. **`data/models/*.joblib`** — Trained binary model artifacts. Reproducible cleanly via `backend.engine.ml_detector`.

---

## 3. Secret & Credential Hygiene Audit
- Verified `.env` is strictly excluded by `.gitignore`.
- `.env.example` contains only blank credential placeholders.
- Standalone clean customer release `CyberShark_Defense_Lightweight_Final.zip` sits strictly in scratch storage outside the Git working tree.

---

## 4. Safe Staging Checklist (Pending User Authorization)

1. Remove or `.gitignore` `data/datasets/`, `data/models/`, `data/chat_attachments/`, `data/evidence_vault/`, `data/events.jsonl*`, and `*.db-*`.
2. Explicitly stage modified source/test/doc files (`git status --short` confirming zero `data/` or `*.db-*` paths).
3. Verify `git diff --check` before any authorized commit or `git push`.
