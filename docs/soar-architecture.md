# CyberShark Defense AI — Autonomous SOAR Architecture
**Document Identifier:** CSDS-DOC-SOAR-ARCH-001  
**Version:** 1.0.0-PROD  
**Classification:** Confidential — Security Architecture & Automation Engineering  
**Standard Compliance:** OASIS CACAO Playbook Specification, NIST SP 800-61

---

## 1. SOAR Engine Overview

The CyberShark Security Orchestration, Automation, and Response (SOAR) engine (`backend.engine.soar_engine`) delivers rapid, repeatable, and audited containment workflows. Recognizing the enterprise risks of disruptive automation, the architecture enforces an uncompromising **Evidence-Before-Action Policy** and multi-layered **Human-in-the-Loop Approval Gates**.

---

## 2. The 12-Step Evidence-Before-Action Sequence

Prior to executing high-impact containment actions (such as host network isolation, account disabling, or firewall block rules), the SOAR engine executes a deterministic 12-step sequence to guarantee operational defensibility and prevent data loss:

```mermaid
sequenceDiagram
    autonumber
    participant Engine as SOAR Engine
    participant Target as Target Host / Network
    participant Vault as Evidence Vault
    participant Gate as Approval Gate

    Engine->>Target: 1. Verify Target Host Connectivity & Reachability
    Engine->>Target: 2. Query Asset Criticality & Business Context
    Engine->>Target: 3. Capture Active Network Connections & Socket Table
    Engine->>Target: 4. Capture Running Process Tree & Parent PID Maps
    Engine->>Target: 5. Capture Volatile Memory Resident Evidence Handle
    Engine->>Target: 6. Capture Local System Event Logs & Security Journals
    Engine->>Vault: 7. Compute SHA-256 Checksums on Acquired Telemetry
    Engine->>Vault: 8. Register Evidence in Chain of Custody Ledger
    Engine->>Engine: 9. Compute Containment Blast-Radius Impact Score
    Engine->>Gate: 10. Evaluate Required Operator Authorization Level
    Gate-->>Engine: 11. Cryptographic Operator Approval Received
    Engine->>Target: 12. Apply High-Impact Containment Action & Verify
```

---

## 3. Human-in-the-Loop Approval Policy

CyberShark categorizes actions by potential business impact:

| Impact Category | Typical Actions | Execution Policy | Required Authorization |
| :--- | :--- | :--- | :--- |
| **LOW (Non-Disruptive)** | Enrich IP, Scan Port, Query DNS, Extract Certificate | Fully Autonomous | System Service Account |
| **MEDIUM (Investigative)** | Collect Memory Dump, Take Disk Snapshot, Kill Untrusted Process | Supervised / Opt-Out | `L2_ANALYST` or higher |
| **HIGH (Disruptive)** | Isolate Network Adapter, Revoke Domain Token, Block BGP Peer | Mandatory Human Gate | `L3_ANALYST`, `INCIDENT_RESPONDER` |
| **CRITICAL (Infrastructure)** | Wipe Machine, Isolate Domain Controller, Rotate Root CA | Dual-Key Authorization | Two `SUPER_ADMIN` signatures |

---

## 4. Blast-Radius Assessment & Safety Guardrails

Before issuing any containment instruction, the SOAR engine computes a **Blast Radius Score (0-100)**:
- Evaluates whether the target is designated as `CROWN_JEWEL` (e.g., Active Directory Domain Controllers, Database Clusters, Core Financial Routers).
- Assesses active connected sessions.
- If the blast radius exceeds threshold 75, autonomous containment is blocked and escalated to the SOC Manager.

---

## 5. One-Click Automated Rollback Protocol

Every containment action registered in `SOARActionModel` generates a corresponding reversible compensation definition:
- For network isolation (`ISOLATE_HOST`): The engine generates an `UNISOLATE_HOST` instruction.
- For process termination: Preserves process binary path and startup parameters.
- For firewall rules: Records unique rule UID for single-call deletion.

Executing `POST /api/v1/soar/actions/{action_id}/rollback`:
1. Asserts operator permissions (`SUPER_ADMIN` or `SOC_MANAGER`).
2. Transmits reversal commands to target endpoint agent or firewall connector.
3. Verifies telemetry restoration.
4. Updates action state to `ROLLED_BACK` and appends audit log entry.
