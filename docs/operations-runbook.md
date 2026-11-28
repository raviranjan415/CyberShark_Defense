# CyberShark Defense AI — Operations Runbook & Quickstart

## 1. Starting the Platform

### Development Mode

1. **Activate Python Virtual Environment & Install Dependencies**:
   ```bash
   .\venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Start the FastAPI Backend Application**:
   ```bash
   .\venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8080 --reload
   ```
   *Health Check*: `http://127.0.0.1:8080/health`  
   *Interactive API Docs*: `http://127.0.0.1:8080/docs`

3. **Start the React/TypeScript Frontend Application**:
   ```bash
   npm run dev
   ```
   *Access UI*: `http://localhost:3000`

---

## 2. Default Initial Credentials (Post-Audit Standardization)

| Role | User ID | Registered Security Email | Initial Password | Permissions Level |
| :--- | :--- | :--- | :--- | :--- |
| **Super Admin** | `CSDSADMIN_1011` | `admin@cybershark.defense` | `@Lpucap1970` | Unrestricted SOC Administration & User Management |
| **L3 Analyst** | `CSDSL3_1012` | `marcus.chen@cybershark.defense` | `@Lpucap1970` | Threat Hunting, Incident Lead, SOAR Approval |
| **L2 Analyst** | `CSDSL2_1013` | `elena.rostova@cybershark.defense` | `@Lpucap1970` | Tier-2 Investigations & Escalation |
| **L1 Analyst** | `CSDSL1_1014` | `devon.miles@cybershark.defense` | `@Lpucap1970` | Tier-1 Alert Triage & Metric Monitoring |
| **Auditor** | `CSDSAUDITOR_1015` | `claire.beauchamp@cybershark.defense` | `@Lpucap1970` | Provenance Inspection & Compliance Audits |
| **Employee** | `CSDSEMPLOYEE_1016` | `alex.rivera@cybershark.defense` | `@Lpucap1970` | Standard Telemetry Reporting |

---

## 3. Running Automated Tests & Verification

Execute the complete test suite:
```bash
.\venv\Scripts\python -m pytest -v tests/
```

Verify frontend production bundle integrity:
```bash
npm run build
```
