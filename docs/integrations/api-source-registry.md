# CyberShark Defense AI — Authoritative API & Integration Source Registry (Phase 5)

**Registry Date:** 2026-11-25  
**Policy:** No external integration may be marked `PASS` without live/authorized verification against documented API specifications. Unavailable external services are classified as `EXTERNAL DEPENDENCY / BLOCKED` or `PARTIAL`.

---

## 1. Verified Internal & Open-Standard Ingestion Protocols

| Provider / Protocol | Official Specification URL | Version | Auth Method | Required Scopes / Permissions | Rate Limits / Batching | Supported Operations | Known Limitations | License Obligations | Last Verified | Integration Test Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **CyberShark Forwarder Protocol** | Internal (`/api/v1/forwarders/*`) | v1.0.0 | Enrollment Token -> SHA-256 `Bearer` Secret | `ENROLLMENT_TOKEN` (enroll), Forwarder Secret (events/heartbeat) | `MAX_BATCH_SIZE=500`, `5MB` max payload | Enroll, Heartbeat, Batch Event Ingestion, Policy Pull | Currently skips auth if `Authorization` header omitted (**P0 fix queued**) | Proprietary (CyberShark) | 2026-11-25 | **PARTIAL (Auth Fix Required)** |
| **Syslog (RFC 5424 / RFC 3164)** | https://datatracker.ietf.org/doc/html/rfc5424 | RFC 5424 | TLS / Mutual TLS or IP ACL (when receiver bound) | Network UDP/TCP 514/6514 | Bounded socket queue | Log reception, RFC 5424 parsing | No dedicated background UDP/TCP socket listener bound in `main.py` yet | Open Standard (IETF) | 2026-11-25 | **NOT IMPLEMENTED (Planned P1)** |
| **HTTP Event Collector (JSON/HEC)** | Internal REST (`/api/v1/events/ingest`, `/api/v1/ingest/hec`) | v1.0 | `Bearer` JWT or Connector API Token | `INGEST_EVENTS` / Valid Connector Token | `5MB` payload limit | Single & batch JSON event ingestion | `/api/v1/events/ingest` currently unauthenticated (**P0 fix queued**) | Proprietary (CyberShark) | 2026-11-25 | **PARTIAL (Auth Fix Required)** |
| **MITRE ATT&CK Enterprise** | https://attack.mitre.org/ | Enterprise v15.1 | None (public CTI taxonomy) | Read-only local catalog | N/A (local SQLite) | Technique lookup, tactic mapping, coverage analysis | Local catalog seeded; live TAXII 2.1 sync requires external internet | Apache 2.0 / MITRE Terms | 2026-11-25 | **PASS** |
| **STIX 2.1 / TAXII 2.1 Threat Feeds** | https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html | STIX 2.1 / TAXII 2.1 | HTTP Basic / API Key / Bearer | Read Threat Indicators | Feed-dependent | IOC bundle ingestion (`indicator` SDO parsing) | External TAXII servers unreachable in offline/sandboxed env; local STIX JSON bundle import planned | OASIS Open Standard | 2026-11-25 | **BLOCKED (External TAXII) / PARTIAL (Local Import)** |

---

## 2. External Cloud & Security Product Connectors (Current Status)

| Provider | Official Documentation URL | API Version | Auth Method | Required Permissions | Rate Limits | Known Limitations & Current CyberShark Status | License Obligations | Last Verified | Integration Test Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **AWS CloudTrail** | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/ | `2013-11-01` (AWS SDK `boto3`) | IAM Role / Access Key (`STS` / SigV4) | `cloudtrail:LookupEvents`, `s3:GetObject` | 2 req/s `LookupEvents` | No `boto3` poller implemented; `connectors.py` `test-connection` currently returns hardcoded mock success | Customer AWS Account & Apache 2.0 (`boto3`) | 2026-11-25 | **BLOCKED (No AWS creds) / MOCK in `connectors.py`** |
| **Microsoft Entra ID / Graph Security** | https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview | Microsoft Graph `v1.0` | OAuth 2.0 Client Credentials | `AuditLog.Read.All`, `SecurityEvents.Read.All` | Tenant-level throttling (429 Retry-After) | No Graph OAuth client implemented yet | Customer M365/Entra License | 2026-11-25 | **BLOCKED (External Tenant Required)** |
| **Wazuh Server API** | https://documentation.wazuh.com/current/user-manual/api/reference.html | Wazuh API `v4.x` | JWT (`POST /security/user/authenticate`) | `agent:read`, `syscheck:read`, `vulnerability:read` | Configurable API limit | `connectors.py` returns synthetic sample only; requires live Wazuh manager URL | GPLv2 (Server) / API client | 2026-11-25 | **BLOCKED (External Server Required)** |
| **Generic Webhook / Syslog / HTTP Endpoint** | N/A (Customer-configured URL/Host) | HTTP/1.1, TLS 1.2+ | Bearer / Custom Header | Customer-supplied | Configurable | `test-connection` must perform real DNS/TCP/HTTP probe with SSRF private-IP guard (for non-admin) or explicit validation | N/A | 2026-11-25 | **PARTIAL (Remediation in Phase 4)** |
