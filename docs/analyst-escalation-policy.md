# CyberShark Defense AI — Multi-Tier Analyst Escalation Policy
**Document Identifier:** CSDS-DOC-SOC-ESC-001  
**Version:** 1.0.0-PROD  
**Classification:** Confidential — Security Operations Center Operations  
**Framework Alignment:** CREST SOC Standards, ISO/IEC 27035

---

## 1. Multi-Tier Escalation Hierarchy

CyberShark Defense AI implements a structured, multi-tier escalation hierarchy engineered to prevent alert fatigue, ensure operational accountability, and guarantee context preservation during incident handovers.

```mermaid
flowchart TD
    L1["Tier 1 Analyst (L1_ANALYST)\nInitial Triage & Alert Validation"] -->|Escalation Event| L2["Tier 2 Analyst (L2_ANALYST)\nIn-Depth Investigation & Scoping"]
    L2 -->|Complex Attack / Advanced Persistence| L3["Tier 3 Lead (L3_ANALYST)\nDeep Forensics & Threat Hunting"]
    L3 -->|Severe Breach / Catastrophic Risk| MGR["SOC Manager / Super Admin\nExecutive Authority & Crisis SOAR"]
```

---

## 2. Escalation Triggers & Criteria

Incidents are escalated between tiers either through automated SLA triggers or explicit analyst actions:

| Source Tier | Target Tier | Standardized Trigger Enum | Criteria Description |
| :--- | :--- | :--- | :--- |
| `L1_ANALYST` | `L2_ANALYST` | `INSUFFICIENT_EVIDENCE_FOR_L1_RESOLUTION` | Alert requires host memory inspection, deep packet analysis, or lateral movement correlation. |
| `L1_ANALYST` | `L2_ANALYST` | `HIGH_SEVERITY_CONFIRMED` | Initial triage confirms true positive exploit attempt on production asset. |
| `L2_ANALYST` | `L3_ANALYST` | `ADVANCED_PERSISTENCE_DETECTED` | Detection of kernel rootkits, memory injection, or custom uncompiled C2 beacons. |
| `L2_ANALYST` | `L3_ANALYST` | `CONTAINMENT_FAILURE` | Automated or manual containment failed to isolate adversary execution. |
| `L3_ANALYST` | `SOC_MANAGER` | `CATASTROPHIC_BUSINESS_IMPACT` | Ransomware propagation, sensitive IP exfiltration, or domain controller compromise. |
| Any | Next Tier | `SLA_BREACH_WARNING` | 75% of target tier resolution time elapsed without stage transition. |

---

## 3. Context Bundling & Handover Protocol

To eliminate information loss during escalation, the `EscalationEngine` (`backend.engine.escalation_engine`) bundles an immutable `contextSnapshot` into the transfer record:

### 3.1 Context Snapshot Structure
```json
{
  "escalationId": "ESC-A98124BF01",
  "incidentId": "INC-2026-0891",
  "incidentTitle": "Suspicious PowerShell Execution with Encoded Payload",
  "fromTier": "L1_ANALYST",
  "toTier": "L2_ANALYST",
  "escalatedBy": "devon.miles@cybershark.defense",
  "escalatedAt": "2026-11-24T00:46:12Z",
  "reason": "Host spawned obfuscated encoded command; attempted connection to unknown external IP.",
  "transferredContext": {
    "affectedAssets": ["CORP-DC-01", "SEC-WS-092"],
    "extractedIndicators": ["198.51.100.45", "powershell -enc JABz..."],
    "completedActions": ["Alert triage completed", "Host flagged in asset ledger"],
    "evidenceIds": ["EVD-981023", "EVD-981024"]
  },
  "status": "PENDING_ACKNOWLEDGMENT"
}
```

---

## 4. Receiver Acknowledgment & SLA Tracking

1. **Pending State:** Escalations remain in `PENDING_ACKNOWLEDGMENT` until an analyst of the receiving tier formally claims or acknowledges the transfer.
2. **Acknowledgment Execution:** Handled via `POST /api/v1/incidents/{incident_id}/escalations/{escalation_id}/acknowledge`.
3. **Escalation Reversion:** If an escalation is not acknowledged within 15 minutes, automated paging dispatches notifications to the on-call SOC Lead.
