# CyberShark Defense AI — Verified API & Integration Registry (Step 6)

This registry tracks all verified internal, open-standard, and external API integrations. See [api-source-registry.md](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/integrations/api-source-registry.md) for full protocol rate limits and licensing details.

| Integration | Protocol / Standard | Auth & Least-Privilege Scope | Verification Status |
| :--- | :--- | :--- | :--- |
| **CyberShark Forwarder v1** | REST HTTPS JSON | Enrollment Token -> SHA-256 `Bearer` Secret | **VERIFIED (`tests/test_receiver.py`)** |
| **HTTP Event Collector (HEC)** | REST HTTPS JSON (`/api/v1/ingest/hec`) | Scoped `ApiKeyModel` (`INGEST_EVENTS`) | **Implementing in Step 4** |
| **Syslog Receiver** | RFC 5424 / RFC 3164 (`/api/v1/ingest/syslog`) | Scoped `ApiKeyModel` or `INGEST_EVENTS` | **Implementing in Step 4** |
| **STIX 2.1 Bundle Import** | OASIS STIX 2.1 JSON (`/api/v1/threats/import-stix`) | JWT + `THREAT_HUNTING` | **VERIFIED (`tests/test_baseline_security_and_p1.py`)** |
| **MITRE ATT&CK Catalog** | ATT&CK Enterprise v15.1 | Local SQLite catalog + JWT | **VERIFIED (`tests/test_dfir_soar_acceptance.py`)** |
| **AWS CloudTrail / Entra ID / Wazuh / External TAXII** | Vendor REST APIs | Customer-supplied IAM/OAuth/JWT | **BLOCKED (External Credentials Required)** |
