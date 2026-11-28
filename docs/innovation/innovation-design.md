# CyberShark Autonomous Evidence Intelligence and Response Engine — Design (Priority 2)

Extends [innovation-architecture.md](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/innovation/innovation-architecture.md) with:
- **Forensic Orchestration (`POST /api/v1/orchestrator/forensics/{incident_id}`)**: Automatically dispatches authorized DFIR collection jobs to `ForensicJobOrchestrator` based on detected evidence gaps.
- **Advanced Response Planning (`POST /api/v1/orchestrator/response-plan/{incident_id}`)**: Combines evidence readiness verification, organizational policy, and approval-gate classification (`POLICY_AUTO` vs `HUMAN_APPROVAL_REQUIRED`).
- **Controlled Learning & Efficiency Measurement**: Records outcomes in `ModelFeedbackModel` (`autoModifyProductionRules: False`) and calculates real DB-backed metrics (`GET /api/v1/orchestrator/efficiency`).
