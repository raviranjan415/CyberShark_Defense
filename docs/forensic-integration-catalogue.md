# CyberShark Defense AI — Forensic Integration Catalogue
**Document Identifier:** CSDS-DOC-DFIR-INT-001  
**Version:** 1.0.0-PROD  
**Classification:** Restricted — SOC Engineering & Security Operations  
**Standard Compliance:** ISO/IEC 27037:2012, NIST SP 800-86, RFC 3227

---

## 1. Executive Summary & Adapter Framework

The CyberShark Forensic Integration Framework provides a decoupled, resilient, and extensible integration layer for digital forensics and incident response (DFIR). Designed to operate under fail-closed security invariants, all forensic adapters must implement the standardized 10-method lifecycle contract governed by `ForensicAdapter` (`backend.dfir.framework.ForensicAdapter`).

### 1.1 The 10-Method Adapter Contract Interface
Every forensic integration module implements the following abstract lifecycle methods:
1. `discover_capabilities() -> Dict[str, Any]`: Returns module identifiers, supported entity types, platform matrix, and parameter constraints.
2. `validate_configuration(config: Dict[str, Any]) -> bool`: Evaluates operational parameters, target identifiers, and credential bindings.
3. `validate_permissions(operator_context: Dict[str, Any]) -> bool`: Enforces RBAC authorization; requires `INCIDENT_RESPONDER`, `L3_ANALYST`, or `SUPER_ADMIN`.
4. `submit_job(parameters: Dict[str, Any]) -> str`: Enqueues an asynchronous forensic task, generating an immutable job ID and registering an initial `QUEUED` state.
5. `get_job_status(job_id: str) -> Dict[str, Any]`: Queries the worker pool for progress percentage, execution state (`RUNNING`, `COMPLETED`, `FAILED`), and diagnostic messages.
6. `cancel_job(job_id: str) -> bool`: Sends an asynchronous interrupt signal, releasing active worker handles and updating the job state to `CANCELLED`.
7. `collect_results(job_id: str) -> Dict[str, Any]`: Gathers structured forensic findings, memory maps, network captures, or process trees from the secure worker buffer.
8. `validate_results(results: Dict[str, Any]) -> bool`: Performs structural schema validation, verifies cryptographic hashes, and asserts that no null payloads exist.
9. `export_report(job_id: str, format_type: str = "json") -> Union[Dict[str, Any], str]`: Produces an exportable report in JSON or Markdown format conforming to court-admissible standards.
10. `health_check() -> Dict[str, Any]`: Assesses runtime dependencies, worker availability, disk storage headroom, and isolation boundaries.

---

## 2. Integrated Forensic Adapters Catalogue

| Adapter Identifier | Component Class | Supported Platforms | Forensic Scope | Primary Artefacts Collected |
| :--- | :--- | :--- | :--- | :--- |
| `ADAPTER-ENDPOINT-001` | `EndpointForensicsAdapter` | Windows 10/11/Server, Linux, macOS | Live system volatile & non-volatile collection | Running processes, open ports, persistence keys, loaded modules |
| `ADAPTER-MEMORY-001` | `MemoryForensicsAdapter` | Windows, Linux (ELF64/x86_64) | Physical RAM & swap dump acquisition | VAD tree analysis, injected code sections, unlinked DLLs |
| `ADAPTER-DISK-001` | `DiskForensicsAdapter` | NTFS, Ext4, XFS, APFS | Raw filesystem & sector-level inspection | MFT entries, USN journal, inode allocations, deleted file blocks |
| `ADAPTER-NETWORK-001` | `NetworkForensicsAdapter` | Global tap, eBPF, PCAP sensors | Deep packet inspection & flow analysis | Protocol decodes, TLS handshake certificates, DNS query cascades |
| `ADAPTER-MALWARE-001` | `MalwareForensicsAdapter` | Isolated Cuckoo / Sandbox Workers | Static & dynamic binary triage | PE headers, section entropy, SSDEEP fuzzy hashes, YARA hits |
| `ADAPTER-TIMELINE-001` | `TimelineReconstructionAdapter` | Cross-platform event correlation | Multi-source unified chronological timeline | Plaso/log2timeline unified events, MACB timestamp sequencing |

---

## 3. Adapter Specifications & Schemas

### 3.1 Endpoint Forensics Adapter (`EndpointForensicsAdapter`)
- **Capability Schema:**
  - `collect_processes`: Boolean flag to traverse running task structures.
  - `collect_network_sockets`: Boolean flag to enumerate TCP/UDP endpoints and owning PIDs.
  - `collect_persistence`: Enumerates Run keys, Scheduled Tasks, and systemd units.
- **Fail-Safe Mechanism:** Scans terminate if host CPU utilization exceeds 30% for 3 consecutive samples, safeguarding operational production workloads.

### 3.2 Memory Forensics Adapter (`MemoryForensicsAdapter`)
- **Acquisition Protocol:** Raw physical memory capture using kernel-mode drivers (`winpmem`, `LiME`) under memory-mapped write locks.
- **Analysis Engine:** Extracts process address space descriptors, detects hollowed processes via PE section mismatch checks, and extracts inline hook pointers.

### 3.3 Disk & File Forensics Adapter (`DiskForensicsAdapter`)
- **Integrity Guarantee:** Direct read-only sector access via raw disk block handles (`\\.\PhysicalDriveN` or `/dev/nvme0n1p1`). All writes strictly prohibited at kernel filter layer.
- **Artefact Parsing:** Master File Table ($MFT) record parsing, Volume Shadow Copy (VSS) differential snapshots, and Linux ext4 journal reconstruction.

### 3.4 Network Forensics Adapter (`NetworkForensicsAdapter`)
- **Capture Ingestion:** High-speed PCAP/PCAP-NG ingestion with hardware timestamping.
- **Flow Reconstruction:** Bidirectional stream reconstruction (BSS), HTTP/2 frame decoding, and TLS SNI certificate anomaly extraction.

### 3.5 Malware & IOC Analysis Adapter (`MalwareForensicsAdapter`)
- **Static Analysis:** SHA-256, MD5, SHA-1 cryptographic fingerprinting, section entropy mapping, import address table (IAT) hash calculation.
- **Signature Engine:** Automated YARA signature compilation and execution against ingested payloads.

### 3.6 Timeline Reconstruction Adapter (`TimelineReconstructionAdapter`)
- **Standardized Timestamp Model:** Canonical UTC timestamps with nanosecond precision.
- **Event Unification:** Correlates filesystem Modified/Accessed/Created/Born (MACB) records with Windows Security Event Logs, Syslog, and proxy access records into an unbroken narrative.

---

## 4. Execution Sandbox & Isolation Architecture

All forensic adapters run inside isolated thread or container sandboxes governed by the `ForensicJobOrchestrator`:
1. **Thread Separation:** No forensic analysis code executes within FastAPI HTTP request-response loops.
2. **Resource Boundaries:** Analysis workers are constrained to 2048 MB memory allocations and 2 core quotas.
3. **Network Quarantine:** Adapters analyzing malicious binaries or raw network traces execute in air-gapped network namespaces with all outbound WAN access blocked.
