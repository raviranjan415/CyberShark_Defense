# CyberShark Defense AI — Incident & Response API Reference
**Document Identifier:** CSDS-DOC-API-RESP-001  
**Version:** 1.0.0-PROD  
**Classification:** Restricted — Integration Engineers & API Consumers  
**Base Route:** `/api/v1`

---

## 1. Incident Lifecycle Management (`/api/v1/incidents`)

### 1.1 Transition Incident Stage
- **Endpoint:** `POST /api/v1/incidents/{incident_id}/transition`
- **Request Body:**
```json
{
  "targetStage": "CONTAINMENT",
  "rationale": "True positive exploit verified on host SEC-WS-092."
}
```
- **Response:**
```json
{
  "incidentId": "INC-2026-0891",
  "previousStage": "INVESTIGATION",
  "currentStage": "CONTAINMENT",
  "lifecyclePhase": "CONTAINMENT",
  "updatedAt": "2026-11-24T00:51:30Z"
}
```

### 1.2 Escalate Incident to Upper Tier
- **Endpoint:** `POST /api/v1/incidents/{incident_id}/escalate`
- **Request Body:**
```json
{
  "targetTier": "L2_ANALYST",
  "trigger": "INSUFFICIENT_EVIDENCE_FOR_L1_RESOLUTION",
  "reason": "Host spawned obfuscated encoded command."
}
```
- **Response:** Returns escalation record with `contextSnapshot` and `status="PENDING_ACKNOWLEDGMENT"`.

### 1.3 Acknowledge Escalation
- **Endpoint:** `POST /api/v1/incidents/{incident_id}/escalations/{escalation_id}/acknowledge`
- **Response:** Updates assigned analyst, locks in acknowledgment timestamp, and updates incident state.

---

## 2. Autonomous SOAR Operations (`/api/v1/soar`)

### 2.1 Trigger 12-Step Evidence-Before-Action Sequence
- **Endpoint:** `POST /api/v1/soar/actions/isolate-with-evidence`
- **Request Body:**
```json
{
  "incidentId": "INC-2026-0891",
  "targetAsset": "SEC-WS-092",
  "approverRole": "SUPER_ADMIN"
}
```
- **Response:**
```json
{
  "actionId": "ACT-ISO-991204",
  "status": "COMPLETED",
  "targetAsset": "SEC-WS-092",
  "evidenceCollected": ["EVD-981023", "EVD-981024", "EVD-981025"],
  "blastRadiusScore": 35,
  "containmentResult": "HOST_NETWORK_ISOLATED"
}
```

### 2.2 Revert Containment Action (One-Click Rollback)
- **Endpoint:** `POST /api/v1/soar/actions/{action_id}/rollback`
- **Response:** Restores host network state, clears quarantine flags, and returns `status="ROLLED_BACK"`.
