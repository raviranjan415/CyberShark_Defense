# CyberShark Defense — Hardware & System Requirements

Sizing baselines below combine directly measured local process telemetry (`148–252 MB` backend Python RSS under load) with documented container requirements (`docker-compose.yml`).

## 1. Profile A: Local Development & Lab Verification
- **Supported Workload:** `1–5` endpoints, `<= 100` EPS, `<= 10` concurrent analysts
- **CPU:** `2–4` physical cores / `4` vCPUs (x86_64)
- **RAM:** `4 GB` minimum (`8 GB` recommended when running local Vite dev + TypeScript builds)
- **Storage:** `20 GB` SSD
- **Software:** Python `3.11–3.13`, SQLite WAL (bundled), Node.js `20+` (for Vite builds only; optional for pre-built static deploy)
- **Observed Resource Footprint:** Backend idle/probe RSS `148–168 MB`; `100,000`-event hot `EventStore` peak RSS `375.06 MB`.

## 2. Profile B: Small Business & Pilot Deployment (`docker-compose.yml`)
- **Supported Workload:** `5–100` endpoints, up to `~1,000` EPS burst (`982.2 EPS` measured locally), `10–250` API users
- **CPU:** `4–8` vCPUs
- **RAM:** `12–16 GB` RAM (allocates `1 GB` OpenSearch JVM + Postgres + Redis + Backend + headroom)
- **Storage:** `250 GB` NVMe SSD (`~35–50 GB` per `100 EPS` per 90-day compressed retention + backups/vault reserve)
- **Network & Ports:**
  - `8080/tcp` (Gateway API / WebSocket behind TLS reverse proxy `443/tcp`)
  - `5514/udp`, `5515/tcp` (Optional Syslog collector)
  - Optional external CyberShark Engine (`55000/tcp`) & Indexer (`9200/tcp`) isolated on private backend network.

## 3. Profile C: Enterprise & Multi-Tenant MSSP Scale (Recommended Architecture)
- **Supported Workload:** `100–2,000+` endpoints, `> 1,000` EPS sustained, `250–2,000` concurrent users *(Untested in multi-node sandbox)*
- **API & Worker Tier:** `2+` stateless Uvicorn/FastAPI nodes behind Nginx/HAProxy (`8 vCPU`, `16 GB RAM` each)
- **Database & Cache:** Managed PostgreSQL 16 (`4–8 vCPU`, `16 GB RAM`, SSD) + Redis 7.4 Streams (`2 vCPU`, `4 GB RAM`)
- **Search Indexer Cluster:** `3+` OpenSearch nodes (`8–16 vCPU`, `32 GB RAM` with `50%` heap lock, high-IOPS NVMe)
- **DFIR Storage:** S3-compatible / immutable NAS mount for `data/evidence_vault/` + off-host backups.

## 4. Endpoint Forwarder Hardware Overhead (`cybershark_forwarder` v2.2.0)
- **Supported OS:** Windows 10/11 / Server (`64-bit`), Ubuntu/Debian/RHEL Linux (`systemd`, `python3-venv`)
- **CPU Overhead:** Negligible background wakeups (`1.5s` flush tick, `20s` heartbeat); native `wevtapi.dll` C-API calls with zero `powershell.exe` child spawns.
- **Memory Overhead:** Typical SQLite WAL spool cursor peak `< 2 MB` (`26.12 KB` measured per streaming 16KB batch); total Python venv footprint ~`50–70 MB` RAM.
- **Disk Spool:** Configurable `CYBERSHARK_BUFFER_MAX_EVENTS=100000` (~`50–150 MB` reserved local spool).
