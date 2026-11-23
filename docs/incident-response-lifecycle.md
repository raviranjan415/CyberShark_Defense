# CyberShark Defense AI — Incident Response Lifecycle
**Document Identifier:** CSDS-DOC-IR-LIFE-001  
**Version:** 1.0.0-PROD  
**Classification:** Restricted — SOC Operations & Incident Handling  
**Standard Compliance:** NIST SP 800-61 Rev 2, ISO/IEC 27035:2016

---

## 1. The 8-Stage Incident Response Lifecycle

CyberShark Defense AI operationalizes the NIST SP 800-61 and ISO/IEC 27035 frameworks into a strict 8-stage state machine governed by the `IncidentLifecycleEngine` (`backend.engine.incident_lifecycle`).

```mermaid
flowchart LR
    DETECTION --> TRIAGE
    TRIAGE --> INVESTIGATION
    INVESTIGATION --> CONTAINMENT
    CONTAINMENT --> ERADICATION
    ERADICATION --> RECOVERY
    RECOVERY --> CLOSURE
    CLOSURE --> LESSONS_LEARNED
```

---

## 2. Phase-by-Phase Task Checklists

### 2.1 Stage 1: Detection
- Real-time event ingestion and correlation against CSQL detection rules.
- MITRE ATT&CK technique extraction and severity scoring.
- Automated alert deduplication and initial blast-radius scoping.

### 2.2 Stage 2: Triage
- Classification by threat category (Ransomware, Data Exfiltration, Unauthorized Access, etc.).
- Validation of false positive risk metrics.
- SLA timer activation based on incident criticality (Critical: 15 min, High: 30 min, Medium: 60 min, Low: 120 min).

### 2.3 Stage 3: Investigation
- Forensic adapter job dispatch (Endpoint, Memory, Network, Malware).
- Evidence Graph entity correlation across 22 supported node types.
- Working copy cloning and IOC extraction.

### 2.4 Stage 4: Containment
- Execution of the 12-Step Evidence-Before-Action sequence.
- Host network isolation, process suspension, or credential revocation.
- Verification of blast-radius confinement.

### 2.5 Stage 5: Eradication
- Persistence removal (scheduled tasks, registry autoruns, systemd units).
- Malware deletion and infected container termination.
- Patching of initial access vulnerability vectors.

### 2.6 Stage 6: Recovery
- Re-imaging or validated restoration of compromised assets from immutable backups.
- Progressive re-introduction of network connectivity under elevated monitoring.
- Verification of business service health and telemetry flow.

### 2.7 Stage 7: Closure
- Mandatory closure checklist verification (see Section 3).
- Executive summary sign-off by Incident Commander.
- Archival of evidence ledger under Legal Hold or standard retention.

### 2.8 Stage 8: Lessons Learned
- Automated retrospective metric generation (MTTD, MTTR, dwell time).
- Rule tuning recommendations to prevent recurrence.
- Stakeholder distribution of final forensic dossier.

---

## 3. Strict Closure Checklist Enforcement

An incident cannot be transitioned to `CLOSURE` unless the following criteria are programmatically verified by `IncidentLifecycleEngine.verify_closure_readiness()`:

1. `root_cause_identified`: Detailed root cause analysis documented.
2. `containment_verified`: Confirmed that threat activity has ceased across all endpoints.
3. `eradication_confirmed`: All indicators of compromise eradicated from affected systems.
4. `evidence_preserved`: All acquired evidence hashed, verified, and sealed in the custody ledger.
5. `threat_intelligence_updated`: Internal IOC database updated with discovered adversary indicators.
6. `formal_report_generated`: Final 22-section forensic dossier generated and attached to case.
