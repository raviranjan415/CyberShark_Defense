# CyberShark Evidence-Aware Autonomous Investigation Orchestrator — Architecture (Phase 10–11)

**Component:** `backend/engine/investigation_orchestrator.py`  
**Router:** `backend/api/routers/orchestrator.py` (`/api/v1/orchestrator/*`)

## 1. Seven Integrated Components
1. **Component A — Investigation Planner (`POST /plan`)**: Synthesizes structured investigation plans from `IncidentModel`/`AlertModel`, `AssetModel`, `EvidenceModel`, `EventStore`, and `MITRE` mappings, outputting `investigationQuestion`, `requiredEvidence`, `availableEvidence`, `missingEvidence`, `recommendedQueries` (CSQL), `recommendedForensicJobs`, and `requiredApprovals`.
2. **Component B — Evidence Gap Intelligence (`analyze_evidence_gaps`)**: Explicitly detects absent process, identity, network flow, FIM, or timeline telemetry and recommends exact collection sources. Never treats missing telemetry as evidence of malicious activity (`missingTelemetryIsNotMalicious: True`).
3. **Component C — Policy-Controlled Execution (`POST /execute`, `POST /runs/{id}/cancel`)**: Runs bounded-timeout, RBAC-checked (`INVESTIGATE_INCIDENTS`), tenant-isolated orchestration, enriches against `ThreatIntelligenceModel`, builds `EvidenceGraphService` context, updates incident timeline, and emits immutable `AuditEntryModel` entries.
4. **Component D — Evidence-Aware Escalation (`recommend_escalation`)**: Recommends `L1_ANALYST`, `L2_ANALYST`, `L3_ANALYST`, or `SOC_MANAGER` with explicit rationale based on severity, asset risk, and forensic gaps.
5. **Component E — Response Readiness Verification (`POST /readiness`)**: Verifies incident scope, target asset existence, supporting evidence presence, RBAC role, and rollback availability before any containment action.
6. **Component F — Controlled Investigation Memory (`POST /outcomes`, `GET /learning`)**: Records analyst-confirmed outcomes into `ModelFeedbackModel` (`PENDING_REVIEW`) and proposes tuning without ever silently mutating production detection rules (`autoModifyProductionRules: False`).
7. **Component G — Efficiency Measurement (`GET /efficiency`)**: Computes measured job collection times and failure rates strictly from persisted database records.
