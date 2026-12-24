# CyberShark Defense — Installation & Customer Onboarding Guide

## 1. Prerequisites & Required Ports
- **Server Runtime:** Python `3.11–3.13` (`pip`, `venv`), Node.js `20+` (only if rebuilding UI), Docker + Compose (for Profile B Postgres/OpenSearch/Redis).
- **Firewall Ports (Private/TLS Only):** `443/tcp` (or `8080/tcp` isolated dev) for UI, API, WebSockets, and forwarder HTTPS ingestion; optional `5514/udp` & `5515/tcp` for syslog sources. Keep PostgreSQL (`5432`), Redis (`6379`), OpenSearch (`9200`), and Engine (`55000`) bound strictly to private internal networks.

## 2. Server Installation (Profile A — Windows & Linux)
1. Clone/extract CyberShark Defense into a private permission-restricted directory.
2. Copy configuration template without committing secrets:
   ```powershell
   copy .env.example .env
   ```
   Set `CYBERSHARK_DEPLOYMENT_PROFILE` (`local`, `lan`, `staging`, or `production`), `CYBERSHARK_PUBLIC_SERVER_URL`, `VITE_DEMO_MODE=false`, and optional AI/OpenSearch/Postgres settings.
3. Install dependencies:
   ```powershell
   python -m venv venv
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   npm ci && npm run build
   ```
4. Launch the unified development stack (`FastAPI :8080` + `Forwarder daemon` + `Vite :3000`):
   ```powershell
   npm run dev
   ```
   Or production/standalone runner: `.\venv\Scripts\python.exe run_local.py`.

## 3. Initial Admin Bootstrap & Security Hardening
- On a fresh database, sign in at `/login` using initial administrator ID **`CSDSADMIN_1011`** and inspect the auto-generated password inside `data/initial_credentials.txt` (or set `CYBERSHARK_SEED_PASSWORD` before first launch).
- Immediately rotate the administrator password under **Account Security**, enable TOTP MFA, delete `data/initial_credentials.txt`, and create a separate recovery administrator.

## 4. Docker Compose Pilot Stack (Profile B)
Set private URL-safe `POSTGRES_PASSWORD` and `REDIS_PASSWORD` in `.env`, then launch:
```bash
docker compose up -d postgres opensearch redis backend
# Optional external Wazuh Engine profile:
docker compose --profile wazuh up -d
```

## 5. Endpoint Forwarder Enrollment & Uninstallation
- Open **Forwarders Management -> Generate Enrollment Token**, copy the single-use PowerShell (`install.ps1`) or Linux Bash (`install.sh`) snippet:
  - **Windows (Elevated PowerShell):** Pass `-Server <URL> -Token <ONE_TIME_TOKEN>`; add `-WheelhouseDir <PATH>` for offline air-gapped networks lacking external PyPI DNS.
  - **Linux (`sudo bash`):** Run `install.sh --server <URL> --token <ONE_TIME_TOKEN>` (registers systemd service `cybershark-forwarder`).
- **Uninstall Safely (Preserves Spool & Audit):**
  - Windows: `install.ps1 -Uninstall -InstallDir <path>`
  - Linux: `install.sh --uninstall --install-dir /opt/cybershark/forwarder`
  - Always click **Revoke** in Forwarders Management before decommissioning an endpoint so stale credentials fail with `HTTP 403`.
