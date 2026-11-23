# CyberShark Defense AI — Chain of Custody Guide
**Document Identifier:** CSDS-DOC-COC-001  
**Version:** 1.0.0-PROD  
**Classification:** Confidential — Legal, Forensics & Compliance  
**Standard Compliance:** ISO/IEC 27037:2012, NIST SP 800-86, FRE Rule 901

---

## 1. Overview & Chain of Custody Principles

The CyberShark Chain of Custody (CoC) module maintains an unbroken, tamper-evident chronological ledger recording the life cycle of every evidence item within the platform. Every receipt, transfer, analysis, replication, legal hold, and export is recorded with microsecond timestamping, cryptographically bound operator signatures, and source authorization tracking.

---

## 2. Chain of Custody Data Model

Every custody event is registered in the database as an immutable `ChainOfCustodyEntryModel` record with the following schema:

| Field Name | Type | Description |
| :--- | :--- | :--- |
| `id` | String (UUID) | Unique custody transaction identifier (`COC-UUID`). |
| `evidence_id` | String | Foreign key to the parent `EvidenceModel`. |
| `timestamp` | UTC DateTime | Canonical microsecond timestamp of the custody transfer. |
| `action` | String | Standardized action enum: `ACQUIRED`, `TRANSFERRED`, `ANALYZED`, `VERIFIED`, `CLONED`, `EXPORTED`, `LEGAL_HOLD_APPLIED`, `LEGAL_HOLD_RELEASED`. |
| `performed_by` | String | Operator User ID, name, and registered email address. |
| `actor_role` | String | Role of operator at execution time (`SUPER_ADMIN`, `L3_ANALYST`, etc.). |
| `location` | String | Secure vault path, worker scratch volume, or offsite court repository. |
| `notes` | String | Legal justification, docket citation, or operational notes. |
| `hash_at_event` | String | SHA-256 fingerprint verified immediately prior to the event. |

---

## 3. Court-Admissible Export Manifests

When evidence is prepared for external legal counsel, law enforcement, or judicial proceedings, the `EvidenceService.generate_export_manifest()` compiles a standardized export package conforming to international forensic reporting standards.

### 3.1 Manifest Structure (`manifest.json`)
```json
{
  "manifestVersion": "1.0-ENTERPRISE",
  "generatedAt": "2026-11-24T00:52:00.000000Z",
  "evidenceId": "EVD-C9881E995408",
  "caseId": "INC-ALPHA-2026",
  "evidenceName": "Suspicious_Process_Dump_wininit.exe",
  "sourceHost": "SEC-WS-092.corp.local",
  "collectorName": "Marcus Chen (L3 Analyst)",
  "sha256Hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "sizeBytes": 1048576,
  "acquisitionMethod": "EndpointVolatileAcquisition-v1",
  "methodologyStandard": "ISO/IEC 27037:2012 / NIST SP 800-86",
  "custodyHistory": [
    {
      "action": "ACQUIRED",
      "timestamp": "2026-11-24T00:45:10.120000Z",
      "performedBy": "devon.miles@cybershark.defense",
      "hashAtEvent": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    {
      "action": "VERIFIED",
      "timestamp": "2026-11-24T00:48:32.400000Z",
      "performedBy": "marcus.chen@cybershark.defense",
      "hashAtEvent": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ],
  "manifestSignatureSha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
}
```

---

## 4. Integrity Verification & Audit Trails

1. **Tamper Proofing:** The `manifestSignatureSha256` represents a deterministic cryptographic hash computed across all serialized fields of the manifest, including the entire nested custody log.
2. **Third-Party Attestation:** Export manifests can be verified by independent forensic examiners using standard CLI hashing tools (`sha256sum -c`) without requiring access to the internal CyberShark platform.
