# CyberShark Defense AI — Forensic API Reference
**Document Identifier:** CSDS-DOC-API-DFIR-001  
**Version:** 1.0.0-PROD  
**Classification:** Restricted — Integration Engineers & API Consumers  
**Base Route:** `/api/v1`

---

## 1. Forensic Job Management (`/api/v1/dfir`)

### 1.1 List Available Adapters
- **Endpoint:** `GET /api/v1/dfir/adapters`
- **Permissions:** `L1_ANALYST`, `L2_ANALYST`, `L3_ANALYST`, `SUPER_ADMIN`
- **Response:**
```json
{
  "total": 6,
  "adapters": [
    {
      "adapterId": "ADAPTER-ENDPOINT-001",
      "name": "Endpoint Forensics Adapter",
      "capabilities": ["collect_processes", "collect_network_sockets", "collect_persistence"],
      "platforms": ["Windows", "Linux", "macOS"]
    }
  ]
}
```

### 1.2 Submit Forensic Job
- **Endpoint:** `POST /api/v1/dfir/jobs`
- **Permissions:** `L2_ANALYST`, `L3_ANALYST`, `SUPER_ADMIN`
- **Request Body:**
```json
{
  "adapterId": "ADAPTER-ENDPOINT-001",
  "incidentId": "INC-2026-0891",
  "targetAsset": "SEC-WS-092",
  "parameters": {
    "extractProcesses": true,
    "extractSockets": true
  }
}
```
- **Response (202 Accepted):**
```json
{
  "jobId": "JOB-B890124A01",
  "status": "QUEUED",
  "progressPercent": 0,
  "submittedAt": "2026-11-24T00:50:00Z"
}
```

### 1.3 Query Job Status & Results
- **Endpoint:** `GET /api/v1/dfir/jobs/{job_id}`
- **Response:**
```json
{
  "jobId": "JOB-B890124A01",
  "status": "COMPLETED",
  "progressPercent": 100,
  "resultsSummary": {
    "processesExtracted": 142,
    "suspiciousSocketsFound": 2
  },
  "extractedEvidenceIds": ["EVD-981023", "EVD-981024"]
}
```

---

## 2. Evidence & Chain of Custody (`/api/v1/evidence`)

### 2.1 Verify Evidence Cryptographic Hash
- **Endpoint:** `POST /api/v1/evidence/{evidence_id}/verify`
- **Response:**
```json
{
  "evidenceId": "EVD-981023",
  "isIntegrityIntact": true,
  "storedSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "calculatedSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "verifiedAt": "2026-11-24T00:52:00Z"
}
```

### 2.2 Create Non-Destructive Working Copy
- **Endpoint:** `POST /api/v1/evidence/{evidence_id}/clone`
- **Response:**
```json
{
  "originalEvidenceId": "EVD-981023",
  "workingCopyEvidenceId": "EVD-981023-CLONE-1",
  "workingCopyLocation": "/vault/scratch/EVD-981023-CLONE-1.raw",
  "status": "ANALYZING"
}
```

### 2.3 Export Evidence Manifest
- **Endpoint:** `GET /api/v1/evidence/{evidence_id}/manifest`
- **Response:** Returns standardized JSON manifest with full chain of custody log and signature.
