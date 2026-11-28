# CyberShark Defense AI — Connector Framework & Integration Guide

## 1. Overview

The Connector Framework provides a uniform, decoupled abstraction for integrating external telemetry and cloud providers into CyberShark Defense AI.

### Standard Lifecycle Methods
Every connector implements the standard lifecycle interface:
- `validate_configuration(config: dict) -> bool`
- `test_connection() -> dict`
- `start_collection()`
- `fetch_events() -> List[dict]`
- `normalize_events(raw_events: List[dict]) -> List[SecurityEvent]`
- `checkpoint() -> dict`
- `health_check() -> dict`
- `stop_collection()`

---

## 2. Supported Connectors & Source Registry

| Connector | Type | Protocol | Auth Mechanism | Health Tracking |
| :--- | :--- | :--- | :--- | :--- |
| **Linux Syslog / Auth** | Log File Tailing | Local File / Tailer | Local File Permissions | Ingestion offset & lag |
| **Windows Event Collector** | Windows Logs | Wineventlog / API | Local System / Security token | Event ID 4625/4624 counters |
| **Web Access (Nginx/Apache)** | Web Server | Access Log Parser | Regex Normalizer | HTTP 200/400/500 metrics |
| **Wazuh Manager API** | EDR / Host SIEM | HTTPS REST API | JWT / Basic Auth | Manager connectivity & sync lag |
| **Network Firewall (Syslog)** | Network | UDP/TCP Syslog | IP Allowlist / Shared secret | Flow packets per second |
