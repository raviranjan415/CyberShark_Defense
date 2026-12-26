# GitHub Pre-Push Diff Review & Exclusion Checklist

- **Local Checkpoint Baseline:** `main` @ `4a782971cd065a971dce36a44d33c945a213fc93` (`origin/main`: `517a4ee`)
- **Push Status:** **PENDING USER AUTHORIZATION** (`origin/main` has NOT been modified).
- **Safe to Stage (`53` Modified Tracked Source/Config Files + New Source/Test/Doc Additions):**
  - Backend fixes: `backend/api/deps.py`, `backend/api/routers/{agents,ai,analyst_playbooks,assets,audit,auth,detections,forwarders,incidents,investigations,mitre,organizations,reports,search,soar,threats,users}.py`, `backend/database/models.py`, `backend/dfir/{frameworks_catalog,mitre_service,orchestrator}.py`, `backend/engine/{ai_evaluation,audit_logger,compliance_catalog,detection_engine,investigation_orchestrator,playbook_orchestrator,soar_engine}.py`, `backend/main.py`
  - Dependencies/Installer/CI: `requirements.txt`, `requirements-dev.txt`, `deploy/installers/install.ps1`, `.github/workflows/ci.yml`
  - Frontend fixes: `src/app/App.tsx`, `src/components/ai/AIInvestigationCard.tsx`, `src/components/phase2/AIPerformanceAndProvidersPanel.tsx`, `src/components/soar/PlaybookExecutionWorkbench.tsx`, `src/pages/...`, `src/routes/AppRoutes.tsx`, `src/services/...`, `src/types/index.ts`
  - Regression & QA artifacts: `tests/test_master_qa_remediation.py`, `CYBERSHARK_BETA_TESTING_PROGRESS.md`, `docs/qa/*`
- **MUST EXCLUDE BEFORE COMMITTING (Never Push to GitHub):**
  - Untracked pytest run artifacts created under `data/chat_attachments/` and `data/evidence_vault/` (`ORG-P2C-*`, `ORG-9280EA33`, `ORG-BECC1B5E`, `ORG-ECB29CE0`) — delete or verify `.gitignore` excludes them before `git add`.
  - Local SQLite files (`*.db`, `*.db-*`), `.env`, logs (`*.log`), and scratch Clean Release binaries outside repo.
