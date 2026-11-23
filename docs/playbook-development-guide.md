# CyberShark Defense AI — Playbook Development Guide
**Document Identifier:** CSDS-DOC-SOAR-PBK-001  
**Version:** 1.0.0-PROD  
**Classification:** Restricted — Detection Engineers & SOC Automation Authors  
**Standard Compliance:** OASIS CACAO Security Playbooks v2.0

---

## 1. Playbook Schema & Architecture

CyberShark playbooks are defined using declarative JSON/YAML structures conforming to the OASIS CACAO (Collaborative Automated Operation of Security Playbooks) standard, registered in the `PlaybookModel` database table.

### 1.1 Structural Components
1. **Metadata:** Unique ID, human-readable name, version, author, target threats, and MITRE ATT&CK technique bindings.
2. **Triggers:** CSQL alert subscriptions, threshold event counters, or manual analyst invocations.
3. **Execution Steps:** Sequential and branching DAG nodes representing automated commands, human approval gates, or evidence collection routines.
4. **Compensation Handlers:** Rollback and cleanup routines triggered upon task failure or operator abort.

---

## 2. Playbook Definition Example: Ransomware Host Isolation

```json
{
  "playbookId": "PBK-RANSOMWARE-CONTAIN-001",
  "name": "Rapid Ransomware Host Isolation and Volatile Forensics",
  "version": "1.2.0",
  "severityThreshold": "HIGH",
  "mitreTechniques": ["T1486", "T1489"],
  "steps": [
    {
      "stepId": "STEP-01",
      "name": "Verify Host Online State",
      "actionType": "PROBE_CONNECTIVITY",
      "onSuccess": "STEP-02",
      "onFailure": "ABORT_AND_PAGE"
    },
    {
      "stepId": "STEP-02",
      "name": "Acquire Volatile Process and Network Evidence",
      "actionType": "COLLECT_FORENSIC_TELEMETRY",
      "parameters": {
        "adapterId": "ADAPTER-ENDPOINT-001",
        "extractSockets": true,
        "extractProcesses": true
      },
      "onSuccess": "STEP-03"
    },
    {
      "stepId": "STEP-03",
      "name": "Request Approval for Network Isolation",
      "actionType": "HUMAN_APPROVAL_GATE",
      "timeoutSeconds": 300,
      "requiredRole": "L2_ANALYST",
      "onSuccess": "STEP-04",
      "onFailure": "ESCALATE_TO_L3"
    },
    {
      "stepId": "STEP-04",
      "name": "Execute Network Quarantine",
      "actionType": "ISOLATE_HOST",
      "rollbackAction": "UNISOLATE_HOST",
      "onSuccess": "STEP-05"
    },
    {
      "stepId": "STEP-05",
      "name": "Dispatch Notification to Slack / PagerDuty",
      "actionType": "SEND_WEBHOOK_NOTIFICATION"
    }
  ]
}
```

---

## 3. Best Practices & Safety Standards

1. **Idempotency:** Every step must be safely retryable without causing duplicate network mutations or corrupting forensic state.
2. **Explicit Timeouts:** Every network and endpoint command must define bounded execution timeouts (max 60 seconds for queries, max 300 seconds for dumps).
3. **Audit Logging:** Every step transition is immutably logged into `AuditEntryModel` with operator identity and execution latency.
4. **Mandatory Rollback Definitions:** High-impact disruptive steps (`BLOCK_IP`, `ISOLATE_HOST`, `SUSPEND_USER`) must specify an automated compensation action.
