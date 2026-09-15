# CyberShark Defense — AI-Powered Security Operations Platform (SOC)

[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-blue.svg)](https://www.typescriptlang.org/)
[![React](https://img.shields.io/badge/React-18.3-cyan.svg)](https://reactjs.org/)
[![Vite](https://img.shields.io/badge/Vite-5.4-purple.svg)](https://vitejs.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-3.4-38bdf8.svg)](https://tailwindcss.com/)
[![OWASP Top 10 2025](https://img.shields.io/badge/Security-OWASP%202025%20Zero--Trust-emerald.svg)](https://owasp.org/)

**CyberShark Defense** is an enterprise-grade, real-time Security Operations Center (SOC) management, threat intelligence, and automated incident response (SOAR) platform built with Zero-Trust governance.

---

## 🚀 Key Features

* **Real-time Live Telemetry & Streaming**: High-throughput SIEM event ingestion simulation (EPS telemetry, multi-stream log pipeline).
* **AI-Assisted Incident Triage & Correlation**: Automated MITRE ATT&CK mapping, threat hunting, and automated root-cause analysis.
* **SOAR Automated Playbooks & Gated Actions**: Enterprise containment workflows, endpoint kernel isolation, firewall updates, and human-in-the-loop approvals.
* **Cryptographic Evidence Provenance & Ledger**: SHA-256 evidence chain verification, tamper-evident audit logs, and compliance report generation.
* **Zero-Trust Role-Based Access Control (RBAC)**: Centralized user governance, dynamic capability matrix editor, and character-sanitized authentication.
* **Persistent Storage**: Persistent state layer backed by client-side browser storage and REST/WebSocket API endpoints.

---

## 🛠️ Technology Stack

* **Frontend Framework**: React 18 with TypeScript
* **State Management**: Zustand & TanStack React Query v5
* **Routing**: React Router v6 with strict RBAC Route Guards
* **Styling**: Tailwind CSS & Lucide Icons
* **Charts & Analytics**: Recharts & Canvas Data Visualizations
* **Build System**: Vite 5

---

## 📦 Getting Started

### Prerequisites
* Node.js (v18+ recommended)
* npm or yarn

### Installation
```bash
# Clone repository
git clone https://github.com/raviranjan415/CyberShark_Defense.git

# Navigate to project directory
cd CyberShark_Defense

# Install dependencies
npm install

# Start development server
npm run dev
```

The application will be accessible at: `http://localhost:3000/`

---

## 🔑 Default Credentials Reference

| Role | Security ID | Security Email | Password | Capability |
| :--- | :--- | :--- | :--- | :--- |
| **Super Admin** | `CSDS-ADMIN1011` | `csds-admin1011@cybershark.defense` | `@lpucap1970` | Full Root & User Governance |
| **L3 Analyst** | `USR-002` | `liam.vance@cybershark.defense` | `SecOps2026!L3` | Deep Triage, SOAR Approval, Threat Hunting |
| **L2 Analyst** | `USR-003` | `sophia.miller@cybershark.defense` | `SecOps2026!L2` | Incident Triage, Threat Ingestion |
| **L1 Analyst** | `USR-004` | `lucas.bennett@cybershark.defense` | `SecOps2026!L1` | Alerts, Logs Explorer, Telemetry |
| **Auditor** | `USR-005` | `olivia.parker@cybershark.defense` | `Auditor2026!` | Audit Ledger & Compliance Reports |
| **Employee** | `USR-006` | `noah.martinez@cybershark.defense` | `Employee2026!` | Basic Alert Telemetry |

---

## 📜 Available Scripts

* `npm run dev` — Start Vite development server with HMR.
* `npm run build` — Compile TypeScript and generate production bundle.
* `npm run preview` — Locally preview production build.
