# CyberShark Defense AI — Evidence Management Guide
**Document Identifier:** CSDS-DOC-EVD-MGT-001  
**Version:** 1.0.0-PROD  
**Classification:** Confidential — Legal, Forensics & Compliance  
**Standard Compliance:** ISO/IEC 27037:2012, Federal Rules of Evidence (FRE Rule 901)

---

## 1. Evidence Architecture & Integrity Principles

Digital evidence managed by CyberShark Defense AI represents court-admissible artifacts. The system guarantees cryptographic integrity, non-repudiation, and immutability from initial acquisition through judicial presentation or secure archival.

### 1.1 Core Principles
- **Bit-Stream Preservation:** Master evidence files are stored in write-once-read-many (WORM) storage volumes.
- **Cryptographic Fingerprinting:** SHA-256 and SHA-512 hashes are computed at the moment of ingestion before any operational interaction occurs.
- **Working Copy Separation:** Analysts are strictly prohibited from inspecting or querying master evidence. All forensic processing operates exclusively on cryptographic clones designated as working copies.
- **Automated Tamper Detection:** Any deviation in byte sequences during scheduled or on-demand verification triggers an automated `COMPROMISED` state transition and dispatches immediate high-priority alerts to the SOC Lead.

---

## 2. Evidence Lifecycle States

```mermaid
stateDiagram-v2
    [*] --> ACQUIRED: Cryptographic Hashing (SHA-256)
    ACQUIRED --> VERIFIED: Initial Integrity Check Passed
    ACQUIRED --> COMPROMISED: Hash Discrepancy Detected
    VERIFIED --> ANALYZING: Working Copy Cloned
    ANALYZING --> VERIFIED: Analysis Complete
    VERIFIED --> LEGAL_HOLD: Judicial / Compliance Hold Applied
    LEGAL_HOLD --> VERIFIED: Hold Released
    VERIFIED --> ARCHIVED: Retention Policy Reached
    ARCHIVED --> [*]: Cryptographic Destruction
```

### 2.1 State Definitions
1. **ACQUIRED:** Raw payload ingested; cryptographic hashes calculated; initial chain of custody record registered.
2. **VERIFIED:** Hash re-verified against initial digest; metadata and source provenance validated.
3. **ANALYZING:** Working copy generated and actively mounted for DFIR adapter processing.
4. **LEGAL_HOLD:** Deletion, modification, and pruning locked; retention timers indefinitely suspended.
5. **COMPROMISED:** Integrity failure; bit-level mismatch detected; evidence quarantined from active cases.
6. **ARCHIVED:** Encrypted cold storage with yearly automated re-hashing.

---

## 3. Working Copy Cloning Protocol

To ensure compliance with ISO/IEC 27037:2012 (Handling of Digital Evidence), CyberShark implements an automated non-destructive cloning service via `EvidenceService.create_working_copy()`:

```python
# Procedural Flow:
1. Verify master evidence item SHA-256 hash.
2. Assert master status is VERIFIED or ACQUIRED.
3. Allocate isolated working directory.
4. Clone byte stream to target working container.
5. Compute SHA-256 of cloned container.
6. Assert clone_hash == master_hash.
7. Record clone creation event in Chain of Custody ledger.
8. Return working copy handle to investigator.
```

---

## 4. Legal Hold Operations

A Legal Hold locks an evidence record against automated data retention purges and manual deletion attempts.

### 4.1 Applying a Legal Hold
- **Authorized Roles:** `SUPER_ADMIN`, `AUDITOR`, `SOC_MANAGER`.
- **API Endpoint:** `POST /api/v1/evidence/{evidence_id}/legal-hold`
- **Audit Requirement:** Must specify legal docket number, custodian identity, and formal rationale.
- **System Action:** Flag `is_legal_hold` set to `True`; retention policy override flag applied.

### 4.2 Releasing a Legal Hold
- Requires dual-analyst confirmation when configured under enterprise multi-custodian security policies.
- An immutable entry is appended to the audit ledger detailing release timestamp, judicial authorization reference, and operator identity.

---

## 5. Tamper Detection & Automated Incident Generation

When `EvidenceService.verify_evidence_integrity()` detects a hash mismatch:
1. Master record `status` is transitioned to `COMPROMISED`.
2. A critical-severity incident is automatically raised (`INC-INTEGRITY-VIOLATION`).
3. An immutable audit record is logged with `status="TAMPER_DETECTED"`.
4. Any active forensic jobs referencing the compromised evidence are terminated with exit reason `EVIDENCE_COMPROMISED`.
