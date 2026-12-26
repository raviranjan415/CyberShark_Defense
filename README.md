# CyberShark Defense

Enterprise **SIEM, AI-Assisted SOC, Controlled SOAR, DFIR Chain of Custody, and Internal SOC Collaboration Platform** engineered for single-host standalone deployments and multi-tenant SOC operations.

> **Current Verified Revision Baseline:** Local QA Signoff (2026-12-26) · Forwarder v2.2.0 · `319/320` automated tests passing (`1` skipped cleanly when external `:55000` / `:9200` cluster is offline) · Independent clean-room release (`CyberShark_Defense_Lightweight_Final.zip`, `2.03 MB` / `7.25 MB` staged, `18` runtime dependencies, `verdict: PASS`).  
> Detailed evidence: [Final Independent QA Report](docs/qa/CyberShark_Final_Independent_QA_Report.md) · [AI & ML Evaluation](docs/qa/CyberShark_AI_Model_Evaluation.md) · [Forwarder 60m Soak Report](docs/qa/CyberShark_Forwarder_Stability_Report.md) · [Dataset Integration](docs/qa/CyberShark_Dataset_Integration_Report.md) · [Concurrency & Resource Benchmark](docs/qa/CyberShark_Resource_Benchmark.md)

---

## Key Capabilities

- **Telemetry Collection & Durable Forwarders (`cybershark_forwarder/`):**
  - Native Windows Event Log collection via Win32 `wevtapi.dll` (multi-channel discovery, `EventRecordID` bookmarks, bounded `initial_backfill=5` tail startup so fresh installs avoid historical log storms).
  - Native Linux `systemd/journald` collector via C `libsystemd.so.0` (`journal_native.py`) and syslog/auth tailing.
  - Crash-safe `FileTailerCollector` with `os.replace` rotated-sibling inode draining (`0` dropped events across log rotations) and SQLite `DiskBoundedQueue` outage buffering (`gzip` wire compression).
  - Reversible forwarder lifecycle management (`suspend`, `unsuspend`, `revoke`, single-use enrollment tokens, `rotate-token`).
- **CSQL Unified Search & 7-Day Hot/Archive Retention (`backend/engine/csql_engine.py`, `event_store.py`):**
  - Boolean AST + piped CSQL search (`where`, `stats`, `timechart`, `top`, `rare`, `dedup`, `eval`, `fields`) with field aliasing and tenant isolation.
  - Grounded Natural-Language to CSQL translation (`nl_search.py`).
  - Automatic 7-day hot retention compaction with binary SHA-256 archived `.jsonl` snapshots searchable via `/api/v1/system-health/archives`, `/archives/search`, and `/archives/{archive_id}/events`.
- **Detection Engineering, CTI & Zero-Leakage AI (`backend/engine/`):**
  - Rule-first deterministic detection engine (`detection_engine.py`) with SigmaHQ YAML compilation & `DISABLED` quarantine (`sigma_compiler.py` + `PyYAML`).
  - Live CTI synchronization (`cti_sync.py`): `CISA_KEV`, `FIRST_EPSS`, STIX/TAXII 2.1 ingestion with Last-Known-Good fallback, and versioned MITRE ATT&CK matrix upgrade/rollback (`mitre_service.py`).
  - Audited, leak-free ML pipeline (`ml_detector.py`) trained/evaluated on non-overlapping Apache-2.0 `OTRF_SECURITY` (`21,277` events across 23 captures) and `SPLUNK_BOTS` v1 (`37,174` synced raw events across IIS/WinEventLog/WinRegistry/FortiGate), with calibrated `mlp_neural` active scoring (`p95=0.315 ms`) and pure-NumPy BPTT GRU sequence evaluation outside runtime bloat.
  - Pluggable multi-provider AI architecture (`grounded_local`, plus optional OpenAI/Gemini/Anthropic/Ollama adapters) that never sends raw telemetry without redaction and never bypasses human SOAR approval gates.
- **DFIR, SOAR, Internal SOC Chat & RBAC (`backend/api/routers/`, `src/`):**
  - Dynamic Attack & Evidence Graph with `csql_pivot_query` generation, neighbor expansion, chronological kill-chain timeline, and SHA-256 evidence vaults (`dfir/`, `evidence_service.py`).
  - Manual, AI-assisted, and policy-governed automatic SOAR execution with mid-flight manual **Takeover** and step-preserving **Resume**.
  - Level-gated per-investigation AI Inventory Reports + built-in encrypted/tenant-isolated **SOC Chat** & one-click internal artifact sharing.
  - Live WebSocket + React Query RBAC synchronization (`permissions_updated`, 1-click delta rollback, RFC 6238 stdlib TOTP MFA + single-use recovery codes, and hash-chained tamper-evident audit logging).
  - Read-only MCP bridge (`cybershark_mcp/server.py`).

---

## Verified Performance & Validation Highlights

| Metric / Verification Area | Verified Result | Source |
|---|---|---|
| **60.66-Min Uninterrupted Forwarder Soak** | `3,639.38 s` continuous Windows + WSL2 Ubuntu `systemd/journald`; `302.07 s` controlled outage; `3` file rotations (`238/238` Windows traceable, `178/178` journald traceable, `135` live OS events across `9` channels); `1,013/1,013` persisted, `0` duplicates | [soak_60min_results.json](docs/qa/soak_60min_results.json) |
| **250 Concurrent Analyst Load (`1,000` reqs)** | `p50 = 306.20 ms`, **`p95 = 1475.47 ms`** (`-73.4%` from `5538.86 ms`), `257.68 req/s`, `0` errors | [concurrency_after_results.json](docs/qa/concurrency_after_results.json) |
| **Automated Test Suite** | **`319 passed, 1 skipped, 0 failed`** (`320` total with `-W error::RuntimeWarning`); `tsc.cmd --noEmit` exit `0` | `tests/` |
| **Browser RBAC & Multi-Persona UI QA (`B11`)** | `9` isolated persona contexts, `8/8` live B11 dynamic grant/revoke/restore modules, `24/24` routes, `0` page errors, `1440px` & `390px` viewports clean | [playwright_qa_results.json](docs/qa/playwright_qa_results.json) |
| **Zero-Mock Clean Release Footprint** | `2.03 MB` ZIP / `7.25 MB` installed (`18` runtime packages; zero `pytest`/`pyotp`/`apscheduler`/`pySigma`/`torch`), `6.73 s` cold start | [lightweight_final_qa_results.json](docs/qa/lightweight_final_qa_results.json) |

---

## Quick Start

### Windows (`Start-Local.bat`)

1. Install Python 3.12+ (or 3.13) and extract/clone the repository to a private writable folder.
2. Run **Start-Local.bat** (first launch creates a virtual environment and installs runtime dependencies from `requirements.txt`).
3. Open [http://127.0.0.1:8080/login](http://127.0.0.1:8080/login):
   - Default initial admin user ID: `CSDSADMIN_1011`
   - Generated password: read `password=` in `data\initial_credentials.txt`
4. Rotate the password immediately under **Account security**, remove `data\initial_credentials.txt`, and create a secondary administrator before enabling TOTP MFA.

### Linux / macOS & Developer Setup

```sh
python3 -m venv venv
./venv/bin/python -m pip install -r requirements.txt
./venv/bin/python run_local.py
```

- **Rebuild the Frontend Console (`src/` -> `dist/`):**
  ```sh
  npm ci
  VITE_DEMO_MODE=false npm run build
  ```
- **Run Automated Tests (Dev Dependencies):**
  ```sh
  ./venv/bin/python -m pip install -r requirements-dev.txt
  ./venv/bin/python -m pytest -W error::RuntimeWarning
  ```

---

## Configuration & Scope Boundaries

- Copy `.env.example` to `.env` for custom deployment profiles (`local`, `lan`, `staging`, `production`), PostgreSQL, OpenSearch (`OPENSEARCH_ENABLED=true`), Redis (`REDIS_ENABLED=true`), or approved LLM endpoints.
- **Explicitly Unprovisioned / External Scopes:**
  - External Engine (`:55000`) & OpenSearch Indexer (`:9200`) integration tests skip cleanly unless external cluster services are started and configured.
  - Non-elevated Windows users cannot read `Windows/Security` (`Event Log Readers` / Administrator privilege required); Sysinternals `Sysmon` requires local Sysmon installation.
  - Optional external datasets (`MICROSOFT_GUIDE` Kaggle auth; `LANL_CYBER` gated portal terms) provide adapters and require operator-supplied local files before sync.

---

## Upgrading Existing Installations

Stop the running service, back up the database, configuration, `data/events.jsonl`, `archives/`, and secrets together, and validate migrations against a private copy first. Rotate legacy shared credentials and review per-organization user access after upgrade (`docs/` guides such as [V3 release notes](docs/RELEASE_CANDIDATE_V3.md) and [live runbook](docs/LIVE_DEPLOYMENT_AND_VERIFICATION_RUNBOOK.md) cover operational procedures).
