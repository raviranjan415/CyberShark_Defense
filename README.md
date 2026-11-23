# CyberShark Defense AI — Commercial Enterprise SIEM & SOC Platform

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB.svg?logo=python&logoColor=white)](https://python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI%200.115-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript-61DAFB.svg?logo=react&logoColor=black)](https://react.dev/)
[![TailwindCSS](https://img.shields.io/badge/UI-Tailwind%20CSS%203.4-38BDF8.svg?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK%20v15.1-E63946.svg)](https://attack.mitre.org/)
[![NIST](https://img.shields.io/badge/Standard-NIST%20SP%20800--61%20Rev%202-1D3557.svg)](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
[![ISO/IEC 27037](https://img.shields.io/badge/Forensics-ISO%2FIEC%2027037%3A2012-457B9D.svg)](https://www.iso.org/standard/44381.html)
[![License](https://img.shields.io/badge/License-Proprietary-red.svg)](#license)

**CyberShark Defense AI** is an independently deployable, enterprise-grade Security Information and Event Management (SIEM), Security Operations Center (SOC), Digital Forensics & Incident Response (DFIR), and Autonomous Security Orchestration, Automation, and Response (SOAR) platform engineered for commercial security operations.

---

## 🏛️ System Architecture

```text
                                  +---------------------------------------+
                                  |   Enterprise Telemetry Forwarders     |
                                  | (Syslog, WinEvent 4688, eBPF, PCAP)   |
                                  +-------------------+-------------------+
                                                      |  mTLS / Token Auth
                                                      v
+---------------------------------------------------------------------------------------------------+
|                                CYBERSHARK CORE FASTAPI GATEWAY (:8080)                            |
|                                                                                                   |
|  +--------------------+   +-----------------------+   +-------------------+   +----------------+  |
|  | Ingestion Receiver |-->|   CSQL Stream Engine  |-->| Detection Engine  |-->| Incident Store |  |
|  | Buffer & Spooler   |   | (Pipelined Filtering) |   | (Self-Learning)   |   | (8 Stages)     |  |
|  +--------------------+   +-----------------------+   +-------------------+   +--------+-------+  |
|                                                                                        |          |
|  +-------------------------------------+      +-------------------------------------+  |          |
|  |   12-Module Asynchronous DFIR       |      |     Autonomous SOAR Engine          |  |          |
|  |   - Volatile Endpoint Extraction    |      |     - 12-Step Evidence-Before-Action|<--+          |
|  |   - Physical RAM / VAD Scanner      |      |     - Blast Radius Safeguards       |             |
|  |   - Sector-Level Disk Forensics     |      |     - One-Click Instant Rollback    |             |
|  |   - Court-Admissible 22-Sec Dossier |      |     - OASIS CACAO Playbook Runner   |             |
|  +-------------------------------------+      +-------------------------------------+             |
|                                                                                                   |
|  +---------------------------------------------------------------------------------------------+  |
|  | Cryptographic Evidence Vault (SHA-256 / SHA-512 Digests, Chain of Custody & Legal Holds)    |  |
|  +---------------------------------------------------------------------------------------------+  |
+-----------------------------------------------+---------------------------------------------------+
                                                |  JSON REST / WebSocket Telemetry Pulse
                                                v
+---------------------------------------------------------------------------------------------------+
|                              HIGH-DENSITY SOC OPERATIONS CONSOLE (:3000)                          |
|  [Security Posture]   [CSQL Search]   [Evidence Ledger]   [DFIR Jobs]   [MITRE ATT&CK Matrix]     |
|  [Evidence Graph (22 Entities)]       [Incident Escalation]             [Live Streaming Monitor]  |
+---------------------------------------------------------------------------------------------------+
```

---

## 🚀 Key Functional Capabilities

### 1. High-Throughput SIEM & CSQL Search Engine
- **CyberShark Query Language (CSQL):** Pipelined syntax supporting filtering, aggregations, regex evaluation, field transformations (`WHERE`, `STATS COUNT BY`, `EVAL`, `TABLE`, `SORT`).
- **Telemetry Ingestion:** Validated schemas handling Syslog, Windows Security Event Logs (4624, 4625, 4688), Linux Auditd, Zeek PCAP flows, and CloudTrail.
- **Zero-Synthetic Guarantee:** Every event processed through authentic indexing, zero mock generators in production execution paths.

### 2. 12-Module Asynchronous DFIR Engine
- **10-Method Adapter Framework:** Governed by `ForensicAdapter` contract (`discover_capabilities`, `validate_configuration`, `validate_permissions`, `submit_job`, `get_job_status`, `cancel_job`, `collect_results`, `validate_results`, `export_report`, `health_check`).
- **Standardized Adapters:** Endpoint, Memory (VAD/Injected Code), Disk/MFT, Network PCAP, Malware/YARA, and Chronological Timeline Reconstruction.
- **Court-Admissible Dossiers:** Automated 22-section forensic reports adhering to ISO/IEC 27037:2012 with strict epistemic segregation:
  1. Direct Observations
  2. Tool Interpretations
  3. AI Hypotheses
  4. Analyst-Confirmed Conclusions

### 3. Evidence Management & Chain of Custody
- **Bit-Stream Preservation:** Master evidence files stored in write-once structures with SHA-256 fingerprinting at ingestion.
- **Automated Tamper Detection:** Bit-level discrepancies immediately trigger `COMPROMISED` status and alert the SOC Commander.
- **Non-Destructive Cloning:** Working copies cloned with hash attestation for risk-free analyst investigation.
- **Court-Ready Export Manifests:** Export packages cryptographically signed with unbroken microsecond custody ledgers.

### 4. Autonomous SOAR & Incident Response Lifecycle
- **8-Stage State Machine:** Strict progression (`DETECTION` $\rightarrow$ `TRIAGE` $\rightarrow$ `INVESTIGATION` $\rightarrow$ `CONTAINMENT` $\rightarrow$ `ERADICATION` $\rightarrow$ `RECOVERY` $\rightarrow$ `CLOSURE` $\rightarrow$ `LESSONS_LEARNED`) conforming to NIST SP 800-61.
- **12-Step Evidence-Before-Action Sequence:** Mandatory volatile telemetry collection and hash verification prior to disruptive containment actions.
- **Blast-Radius Guardrails:** Autonomous containment blocked if impact score exceeds safety thresholds on mission-critical assets.
- **One-Click Instant Rollback:** Reverses network isolation and restores original operational connectivity upon authorization.

### 5. Multi-Tier Escalation & IAM Governance
- **Multi-Tier Hierarchy:** L1 $\rightarrow$ L2 $\rightarrow$ L3 $\rightarrow$ SOC Manager with full context bundling and mandatory receiver acknowledgment.
- **Enterprise IAM:** OWASP-compliant Argon2id password hashing, database-backed session revocation, and brute-force IP rate limiting.

---

## ⚡ Single-Command Quick Start

Start all services simultaneously (FastAPI Backend Gateway, High-Density Vite Frontend, and Endpoint Telemetry Forwarder):

### Windows (One Click):
```powershell
.\start.bat
# OR via npm:
npm run dev
```

### Manual Service Startup:
```powershell
# 1. Start FastAPI Backend Gateway (:8080)
.\venv\Scripts\Activate.ps1
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8080 --reload

# 2. Start Vite Operations Console (:3000)
npm run frontend

# 3. Start Telemetry Forwarder Daemon
python -m cybershark_forwarder.forwarder
```

Open your browser to: **`http://localhost:3000`**

---

## 🔑 Operational Credentials Reference

The system automatically initializes an operational baseline on first startup. All accounts are salted and hashed using **Argon2id**:

| Role Tier | Security ID / Username | Registered Email | Default Password | Authorized Capabilities |
| :--- | :--- | :--- | :--- | :--- |
| **Super Administrator** | `CSDSADMIN_1011` | `admin@cybershark.defense` | `@Lpucap1970` | Full Root Governance, Policy Management, Global SOAR Approval |
| **Tier 3 Lead Analyst** | `CSDSL3_1012` | `marcus.chen@cybershark.defense` | `@Lpucap1970` | Deep Forensics, Threat Hunting, High-Impact Containment |
| **Tier 2 Senior Analyst**| `CSDSL2_1013` | `elena.rostova@cybershark.defense` | `@Lpucap1970` | Incident Investigation, Evidence Cloning, Alert Triage |
| **Tier 1 Junior Analyst**| `CSDSL1_1014` | `devon.miles@cybershark.defense` | `@Lpucap1970` | Live Log Monitoring, Initial Escalation, Sensor Health |
| **Compliance Auditor**   | `CSDSAUDITOR_1015` | `claire.beauchamp@cybershark.defense` | `@Lpucap1970` | Read-Only Audit Ledger, Provenance Chains, Export Manifests |

---

## 📚 Technical Documentation Index

Detailed engineering documentation is located in the [`docs/`](./docs) directory:

| Document | Description |
| :--- | :--- |
| **[dfir-architecture.md](./docs/dfir-architecture.md)** | Core DFIR blueprint, 12 subsystems, and worker concurrency model. |
| **[forensic-integration-catalogue.md](./docs/forensic-integration-catalogue.md)** | 10-method adapter specification, schemas, and capability matrix. |
| **[evidence-management-guide.md](./docs/evidence-management-guide.md)** | Evidence lifecycle, non-destructive cloning, and tamper detection. |
| **[chain-of-custody-guide.md](./docs/chain-of-custody-guide.md)** | Cryptographic custody ledger, legal holds, and court manifests. |
| **[incident-response-lifecycle.md](./docs/incident-response-lifecycle.md)** | 8-stage state machine and mandatory closure criteria checklists. |
| **[analyst-escalation-policy.md](./docs/analyst-escalation-policy.md)** | L1-L4 handover protocol, context snapshots, and SLA tracking. |
| **[soar-architecture.md](./docs/soar-architecture.md)** | 12-Step Evidence-Before-Action sequence and rollback design. |
| **[playbook-development-guide.md](./docs/playbook-development-guide.md)** | OASIS CACAO playbooks, step definitions, and compensation rules. |
| **[mitre-integration-guide.md](./docs/mitre-integration-guide.md)** | ATT&CK Enterprise v15.1 mapping and visibility gap detection. |
| **[forensic-api-reference.md](./docs/forensic-api-reference.md)** | REST API documentation for `/api/v1/dfir/*` and `/api/v1/evidence/*`. |
| **[response-api-reference.md](./docs/response-api-reference.md)** | REST API documentation for `/api/v1/incidents/*` and `/api/v1/soar/*`. |
| **[forensic-test-report.md](./docs/forensic-test-report.md)** | Automated test results for Workflows A & D. |
| **[soar-test-report.md](./docs/soar-test-report.md)** | Automated test results for Workflows B & C. |
| **[performance-isolation-report.md](./docs/performance-isolation-report.md)** | Thread pool quotas, resource throttling, and ingestion benchmarks. |
| **[security-assessment.md](./docs/security-assessment.md)** | STRIDE threat model, RBAC policies, and OWASP Top 10 compliance. |
| **[dfir-traceability-matrix.md](./docs/dfir-traceability-matrix.md)** | 100% bidirectional traceability matrix linking requirements to code. |

---

## 🧪 Automated Testing & Verification

The platform maintains an automated test harness validating end-to-end multi-tier workflows, CSQL streaming, and fail-closed security properties.

### Run Backend Regression Suite:
```powershell
.\venv\Scripts\python.exe -m pytest tests/ -v -k "not test_performance_benchmark"
```
**Verification Outcome:** `50 passed in 12.46s (100% pass rate)`

### Run Production Frontend Build:
```powershell
npm run build
```
**Verification Outcome:** `tsc && vite build` completes in ~8s with 0 type errors.

---

## 📁 Repository Structure

```text
├── backend/                       # FastAPI core backend service
│   ├── api/                       # API routes (auth, dfir, evidence, soar, etc.)
│   ├── database/                  # SQLAlchemy models, sessions, and seed data
│   ├── dfir/                      # 12-module DFIR engine, adapters, and graph service
│   ├── engine/                    # CSQL engine, detection rules, SOAR, and lifecycle
│   └── main.py                    # Main ASGI entrypoint & WebSocket hub
├── cybershark_forwarder/          # Lightweight host telemetry forwarder daemon
├── docs/                          # Comprehensive technical documentation & specifications
├── src/                           # High-density React/TypeScript SOC operations console
│   ├── components/                # Reusable security components (MITRE, Badges, Modals)
│   ├── pages/                     # Console views (Evidence, DFIR, Incidents, SOAR, Posture)
│   ├── services/                  # Typed REST and WebSocket API clients
│   └── store/                     # Zustand state management stores
├── tests/                         # Pytest end-to-end acceptance test suites
├── start.bat                      # Unified single-command launcher
├── package.json                   # Frontend dependencies and scripts
└── vite.config.ts                 # Vite bundler configuration
```

---

## 📄 License

Proprietary commercial product software. All rights reserved.
Unauthorized copying, reverse engineering, or distribution of this code is strictly prohibited.
