# CYBERSHARK DEFENSE AI — DIGITAL FORENSICS & INCIDENT RESPONSE (DFIR) ARCHITECTURE

## 1. Executive Summary & Product Objective

CyberShark Defense AI incorporates a modular, enterprise-grade Digital Forensics and Incident Response (DFIR) engine designed for production deployment in commercial Security Operations Centers (SOCs). Rather than presenting simulated dashboards, CyberShark implements an asynchronous, job-governed, non-destructive forensic architecture capable of acquiring, preserving, analyzing, and synthesizing evidentiary telemetry across endpoints, volatile memory, disk artifacts, network flows, and malicious binaries.

All forensic collection and response actions adhere strictly to **customer-authorized boundaries** and comply with **ISO/IEC 27037:2012** (*Guidelines for identification, collection, acquisition and preservation of digital evidence*) and **NIST SP 800-86** (*Guide to Integrating Forensic Techniques into Incident Response*).

---

## 2. Architectural Blueprint

The DFIR engine operates as a decoupled backend subsystem communicating through typed REST interfaces, isolated worker threads, and an ACID-compliant relational ledger:

```
+---------------------------------------------------------------------------------------------------+
|                                  CYBERSHARK UNIFIED SOC CONSOLE                                   |
|   [Evidence Ledger]     [DFIR Jobs Queue]     [22-Section Dossiers]     [MITRE Matrix]    [SOAR]  |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v  (Authenticated REST TLS 1.3 / Bearer JWT)
+---------------------------------------------------------------------------------------------------+
|                                      API ROUTING & RBAC GATEWAY                                   |
|   /api/v1/dfir/jobs       /api/v1/dfir/reports       /api/v1/evidence       /api/v1/mitre         |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                                   FORENSIC JOB ORCHESTRATOR                                       |
|  - Idempotent Queue Management (Deduplication)                                                    |
|  - RBAC Scope & Target Validation (L2/L3 Gatekeeper)                                              |
|  - ThreadPoolExecutor Worker Pool (Resource Capped: CPU <= 30%, Mem <= 256MB)                     |
|  - Asynchronous Job Lifecycle State Machine:                                                      |
|      AWAITING_APPROVAL -> QUEUED -> RUNNING -> COMPLETED / FAILED / CANCELLED                     |
+---------------------------------------------------------------------------------------------------+
              |                                            |                                 |
              v                                            v                                 v
+---------------------------+             +--------------------------------+   +--------------------+
|  VERIFIED TOOL ADAPTERS   |             |   TAMPER-EVIDENT EVIDENCE     |   | 22-SECTION DOSSIER |
|  - Endpoint Collector     |             |         MANAGEMENT             |   |     GENERATOR      |
|  - Memory Analyzer        |             |  - SHA-256 Baseline Hashing    |   | - 4 Epistemic Axes |
|  - Disk/Artifact Engine   | ----------> |  - Working Copy Cloning        | ->| - Formal Markdown  |
|  - Network Packet Engine  |             |  - Legal Hold Governance       |   | - JSON Dossier     |
|  - Static Malware Scanner |             |  - Cryptographic Chain-of-     |   | - Attestation Seal |
|  - Timeline Reconstructor |             |    Custody Ledger              |   +--------------------+
+---------------------------+             +--------------------------------+             |
              |                                            |                             |
              v                                            v                             v
+---------------------------------------------------------------------------------------------------+
|                                 ENTERPRISE SQLITE / RELATIONAL STORE                              |
|   [forensic_jobs]    [evidence]    [chain_of_custody_entries]    [forensic_reports]    [audit]    |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. The 12 Modular DFIR Subsystems

CyberShark defines 12 dedicated forensic subsystems:

| # | Subsystem | Implementation Architecture | Security Constraints |
|---|---|---|---|
| 1 | **Endpoint Forensics** | Non-invasive process lineage, network sockets, active users, services via `EndpointForensicsAdapter`. | Read-only volatile telemetry; customer-authorized target scope only. |
| 2 | **Memory Forensics** | Process injection, RWX heap anomaly detection, LSASS handle enumeration via `MemoryForensicsAdapter`. | Isolated worker thread; zero outbound networking; memory ceiling 1024 MB. |
| 3 | **Disk & File Forensics** | Partition metadata, NTFS/ext4 timestamp verification (MACB), unquoted service paths via `DiskForensicsAdapter`. | Write-blocker emulation; read-only file access; target path validation. |
| 4 | **Windows Artefact Analysis** | Event log triage (Security 4624/4688), Registry run keys, scheduled tasks, Shimcache, Amcache. | Automated sanitization; no customer PII extraction beyond security scope. |
| 5 | **Linux Artefact Analysis** | Auditd logs, systemd service unit integrity, cron entries, `/proc` virtual filesystem inspection. | Rootless worker execution wherever possible; non-destructive read operations. |
| 6 | **macOS Artefact Analysis** | Unified log query integration, LaunchDaemons, LaunchAgents, TCC privilege database triage. | Read-only extraction conforming to Apple privacy sandbox frameworks. |
| 7 | **Browser Artefact Analysis** | Profile history, download cache, extension manifest verification, cookie session inspection. | Strict redaction of credential fields; privacy-preserving hash matching. |
| 8 | **Network Forensics** | PCAP packet parsing, TLS handshake JA3 fingerprinting, DNS tunnel detection via `NetworkForensicsAdapter`. | Flow-level metadata extraction; payload size bounding to 10 MB per job. |
| 9 | **Malware & IOC Analysis** | PE/ELF structural analysis, YARA memory rule evaluation, import table hashing via `MalwareForensicsAdapter`. | Isolated sandboxed static disassembly; strict execution ban on live binary. |
| 10 | **Timeline Reconstruction** | Unified cross-source chronology correlating disk, auth, network, and endpoint events via `TimelineReconstructionAdapter`. | Read-only compilation; sub-millisecond UTC time normalization. |
| 11 | **Evidence Verification** | Cryptographic SHA-256 verification, automatic `COMPROMISED` marking on bit-level tamper detection. | Zero-trust verification; fails closed upon byte discrepancy. |
| 12 | **Forensic Dossier Reporting** | 22-section automated dossier generation with 4 strict epistemic categorizations via `ForensicReportService`. | Epistemic separation between direct observations, tools, AI, and analyst. |

---

## 4. Asynchronous Job Lifecycle & State Machine

Heavy forensic collection is **never executed synchronously within HTTP request handlers**. Every forensic request creates a persistent `ForensicJobModel` record and is handed off to the internal thread worker pool:

```
[POST /api/v1/dfir/jobs]
         |
         v
+-------------------------+
|    Permission Check     | ---> Role != L2/L3/Admin? ---> [403 FORBIDDEN]
+-------------------------+
         |
         v
+-------------------------+
|   Deduplication Check   | ---> In-flight job exists on target? ---> [Return Existing Job]
+-------------------------+
         |
         v
+-------------------------+       Requires L3 Approval?
|  Job Record Created     | ---------------------------------+
|  Status: QUEUED         |                                  |
+-------------------------+                                  v
         |                                       +-------------------------+
         v                                       | Status:                 |
+-------------------------+                      | AWAITING_APPROVAL       |
| Worker Thread Spawned   |                      +-------------------------+
| Status: RUNNING (25%)   |                                  |
+-------------------------+                      [POST /jobs/{id}/approve]
         |                                                   |
         v                                                   +--------------------> (Resume QUEUED)
+-------------------------+
| Execute Adapter Task    | ---> Uncaught Error? ---> [Status: FAILED + Log Diagnostics]
+-------------------------+
         |
         v
+-------------------------+
| Hash Payload (SHA-256)  |
| Store Evidence Item     |
| Record Chain of Custody |
| Progress: 100%          |
| Status: COMPLETED       |
+-------------------------+
```

---

## 5. Failure Handling, Concurrency & Worker Isolation

1. **Deadlock Prevention & Concurrency**:
   - The SQLite database engine is initialized with `check_same_thread=False` and a `timeout=30` busy handler, preventing lock starvation during simultaneous analyst API requests and worker thread writebacks.
2. **Resource Throttling**:
   - Each worker job checks CPU and memory limits. Thread execution priority is set to lower-than-normal to guarantee SIEM telemetry ingestion is never starved by active forensic acquisition.
3. **Graceful Timeout & Cancellation**:
   - Jobs carry a strict timeout (60 to 300 seconds depending on module). Analysts may cancel running jobs at any time via `POST /api/v1/dfir/jobs/{job_id}/cancel`.
4. **Idempotent Retry**:
   - Failed or cancelled jobs can be safely retried without orphaned state via `POST /api/v1/dfir/jobs/{job_id}/retry`.
