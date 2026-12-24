# CyberShark Defense — Phase 3 Repository & Architecture Inventory

## 1. Source Control & Checkpoint Baseline
- **Git Base Revision:** `517a4ee90b1f2187a0a38c79e8811a8d887f265d` (Phase 1–2 hardened working tree on top)
- **Pre-Phase-3 Recoverable Checkpoint:** `docs/phase3/artifacts/pre_phase3_baseline_manifest.json` (`336` core source/config/script files SHA-256 hashed prior to Phase 3 edits) + `docs/phase3/artifacts/cybershark_pre_phase3_backup.db` (online SQLite WAL backup)

## 2. Repository Module & Inventory Structure
- **Function Inventory Summary (`02-function-verification.csv`):**
  - **Total Functions Discovered:** `1,607`
    - `Python`: `1,182` (`backend/`, `cybershark_forwarder/`, `cybershark_mcp/`, `scripts/`)
    - `TypeScript / React`: `421` (`src/`)
    - `PowerShell`: `4` (`deploy/installers/install.ps1` + `agent/windows/install.ps1`)
  - **Classification Breakdown:**
    - `VERIFIED`: `1,296`
    - `PARTIAL`: `240` (TypeScript interactive widgets verified via compiler/build/API, OS-specific event/journald collector branches, utility/report scripts)
    - `BLOCKED`: `70` (External `:55000` Engine client, `:9200` OpenSearch remote index client offline in sandbox)
    - `DEPRECATED`: `1` (`backend/database/migrate.py::auto_migrate_sqlite`, superseded by `backend/database/migrations/runner.py`)
- **Feature Inventory Summary (`03-feature-verification.csv`):** `22` platform feature domains evaluated cleanly (`VERIFIED`, `PARTIAL`, `BLOCKED`).

## 3. Core Architecture Stack
- **Backend API & Engine:** FastAPI `0.136.0`, Uvicorn `0.44.0`, SQLAlchemy `2.0.49`, Pydantic `2.14.1`, Argon2id (`argon2-cffi`), PyJWT, ReportLab `4.4.10`, `psutil` `7.2.2`
- **Databases & Storage Tiers:** SQLite WAL / PostgreSQL 15+ (`psycopg2-binary`), local `EventStore` indexed ring + daily JSONL, optional OpenSearch `2.17.1`, optional Redis `7.4` Streams, DFIR `0o444` read-only file vault
- **Endpoint Telemetry Agent:** Pure-Python `cybershark_forwarder` v`2.2.0` (`wevtapi.dll` native Windows Event Log reader, Linux `journald`/tailer, `DiskBoundedQueue` SQLite WAL spool with gzip compression & streaming `get_batch`)
- **AI / Search / MCP:** Modular multi-model AI gateway + 6-category evaluation (`backend/engine/ai_providers.py`, `ai_evaluation.py`), CSQL v2 (`csql_engine.py`), 18-tool Read-Only MCP stdio server (`cybershark_mcp/server.py`)
- **Frontend UI:** React `18.3.1`, TypeScript `5.6.3`, Tailwind CSS, Recharts, Zustand (`2,599` Vite production modules)

## 4. Duplicate, Mock & Deprecated Audit Findings
- **Deprecated Module Identified:** `backend/database/migrate.py` (`auto_migrate_sqlite`) has zero runtime callers; `backend/database/migrations/runner.py` (`run_pending_migrations`, schema version `2026.12.24.003`) is the sole active migrator. Retained safely for backward CLI compatibility without breaking imports.
- **Mock Code Isolation:** `src/mocks/mockData.ts` and `src/services/mock/mockStore.ts` remain strictly gated behind `USE_MOCK_API` (`import.meta.env.VITE_DEMO_MODE === 'true'`, default `false`).
- **Installer Hierarchy:** `agent/windows/install.ps1` cleanly delegates to `deploy/installers/install.ps1` (`/api/v1/forwarders/install/windows.ps1`).
- **Zero Technical Feasibility Manual Present:** No file matching `*feasibility*` or `Pilot_V3_Functions.csv` existed in the repository root; Phase 2 & Phase 3 inventories were regenerated cleanly from live AST + behavioral scans.
