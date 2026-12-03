# CyberShark Defense — Live Deployment & Verification Runbook

This runbook documents how to stand up the full **CyberShark Defense** stack (Control Plane API, PostgreSQL, Redis, CyberShark Engine `:55000`, CyberShark Indexer `:9200`, and Frontend UI), enroll real Windows 11 / Linux endpoints, verify telemetry across all modules, and run live E2E certification.

---

## 1. Prerequisites

- Docker Desktop / Docker Engine with Compose v2 (`docker compose version`)
- Git
- Python 3.11+ (`venv` configured for backend & certification tests)
- Node.js 18+ (frontend production build)
- At least **8 GB RAM** allocated to Docker for the single-node CyberShark Engine + Indexer containers.

---

## 2. Launch CyberShark Engine & Indexer

### Option A — Linux VM / AWS EC2 (`bash`)

```bash
# Ensure sufficient virtual memory map count for OpenSearch / CyberShark Indexer
sudo sysctl -w vm.max_map_count=262144

chmod +x scripts/setup_cybershark_engine.sh
./scripts/setup_cybershark_engine.sh
```

### Option B — Windows Docker Desktop (`PowerShell`)

```powershell
# Ensure WSL2 memory / vm.max_map_count is >= 262144 in Docker Desktop WSL backend if needed:
wsl -d docker-desktop sysctl -w vm.max_map_count=262144

.\scripts\setup_cybershark_engine.ps1
```

Both scripts:
1. Pull the single-node engine & indexer stack (`v4.14.1` by default, configurable via `WAZUH_DOCKER_VERSION`).
2. Enable JSON alert & archive logging (`<jsonout_output>yes</jsonout_output>`, `<logall_json>yes</logall_json>`).
3. Generate TLS certificates for Indexer/Engine communication.
4. Attach the containers to the shared `cybershark-net` Docker network and expose ports `55000` (Engine API), `9200` (Indexer HTTP/HTTPS), `1514` (agent events), `1515` (agent enrollment), and `514/udp` (syslog).

---

## 3. Configure Environment Variables (`.env`)

Copy `.env.example` to `.env` and configure the live endpoints and credentials:

```env
# Live Control Plane & UI (disable demo mode)
VITE_API_BASE_URL=/api/v1
VITE_DEMO_MODE=false
VITE_WS_URL=/ws

# Storage, Search & Real-Time Streaming
DATABASE_URL=postgresql+psycopg2://cybershark:CyberSharkPgDev!2026@postgres:5432/cybershark
OPENSEARCH_ENABLED=true
OPENSEARCH_URL=https://127.0.0.1:9200
OPENSEARCH_USER=admin
OPENSEARCH_PASSWORD=<your-indexer-admin-password>
OPENSEARCH_VERIFY_CERTS=false

REDIS_ENABLED=true
REDIS_URL=redis://:CyberSharkRedisDev!2026@127.0.0.1:6379/0

# Live CyberShark Engine & Indexer API Connections
WAZUH_API_URL=https://127.0.0.1:55000
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=<your-engine-api-password>
WAZUH_INDEXER_URL=https://127.0.0.1:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASSWORD=<your-indexer-admin-password>
WAZUH_VERIFY_SSL=false

# Optional Grounded AI Report Provider (grounded_local | openai | gemini | ollama)
AI_REPORT_PROVIDER=grounded_local
AI_API_URL=
AI_API_KEY=
AI_MODEL_NAME=
AI_TIMEOUT_SECONDS=20
```

> **Note:** When running the backend inside Docker Compose (`docker compose up -d`), point `WAZUH_API_URL` and `WAZUH_INDEXER_URL` at container hostnames (`https://wazuh.manager:55000` and `https://wazuh.indexer:9200`). For local Python/uvicorn processes on the host OS, keep `https://127.0.0.1:55000` and `https://127.0.0.1:9200`.

Start the CyberShark control plane stack:

```bash
# Full containerized stack
docker compose up -d --build

# Or local backend + frontend development servers
./venv/Scripts/python.exe -m uvicorn backend.main:app --host 0.0.0.0 --port 8080
npm run dev
```

---

## 4. Enroll a Real Windows 11 or Linux Endpoint (60 Seconds)

1. Log into CyberShark Defense (Admin / L3 credentials) and navigate to **Forwarders Management**.
2. Click **Generate Enrollment Token**, select the OS profile (**Windows 11** or **Linux**), and copy the generated one-line installer command.
3. Run the installer on the target endpoint:
   - **Windows 11 (Administrator PowerShell):**
     ```powershell
     Invoke-RestMethod -Uri "http://<CYBERSHARK-HOST>:8080/api/v1/forwarders/install/windows.ps1?token=<ENROLL_TOKEN>" -OutFile install-forwarder.ps1
     .\install-forwarder.ps1
     ```
   - **Linux (`bash`):**
     ```bash
     curl -fsSL "http://<CYBERSHARK-HOST>:8080/api/v1/forwarders/install/linux.sh?token=<ENROLL_TOKEN>" | sudo bash
     ```
4. Confirm agent registration succeeds (`TELEMETRY_ACTIVE` in **Forwarders Management** and active agent ID in **Engine Overview**).

---

## 5. End-to-End UI Telemetry Verification Checklist

Once your endpoint is reporting live events:

1. **System Health (`/system-health`):** Confirm `CyberShark Engine: CONNECTED`, `CyberShark Indexer: CONNECTED`, real EPS pulse > 0, and healthy database/Redis status.
2. **Forwarders Management (`/forwarders`):** Verify the enrolled host appears with status `TELEMETRY_ACTIVE`, recent heartbeat, and delivered event counter incrementing.
3. **Logs Explorer (`/logs` & `/search`):** Run CSQL queries such as `search host="<HOSTNAME>" | timechart span=5m count by severity` and verify Natural Language to CSQL translation returns grounded results with zero empty-placeholder fallback.
4. **Assets & Inventory (`/assets`):** Open the endpoint details view -> confirm live **Syscollector Inventory** (OS, packages, open ports, processes), **FIM** file hashes, **CIS Posture (`/posture`)**, and **Live CVEs (`/vulnerabilities`)**.
5. **Evidence Graph & Incidents (`/evidence-graph`, `/incidents`):** Run **Correlate Live Alerts**, inspect dynamic risk scores + CVE exposure, open **Attack Graph**, and test **Expand Node**.
6. **Investigations — Level-Gated AI Inventory Reports (`/investigations`):** Request an L2/L3-gated AI Inventory & History Report, verify L1 approval returns `403`, authorize via L2/L3, inspect SHA-256 chain verification, and export `.pdf`, `.json`, and `.md`.
7. **SOC Chat & Secure Sharing (`/soc-chat`):** Open an Investigation War Room, share the generated AI Inventory Report internally, and confirm unread badge increments on recipient accounts.

---

## 6. Execute Live Certification Suite

With the live CyberShark Engine (`:55000`) and Indexer (`:9200`) running and `.env` configured, run the non-mocked live connectivity certification test:

**Windows (PowerShell):**
```powershell
.\venv\Scripts\python.exe -m pytest -v -m live_engine tests/test_cybershark_full_production_e2e.py
```

**Linux / macOS:**
```bash
./venv/bin/pytest -v -m live_engine tests/test_cybershark_full_production_e2e.py
```

When `:55000` or `:9200` is unreachable (offline CI or unit-test workstation), Section B cleanly skips while Section A certifies the full Stages 1–6B application stack against deterministic fixtures.
