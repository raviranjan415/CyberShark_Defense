# CyberShark Defense AI — Root-Cause Analysis Report (Part 10, Deliverable 1)

**Audit Date:** 2026-11-25  

## 1. Problem 1: Fake Devices and Simulated Log Sources in Inventory
- **Root Cause A (`backend/database/seed_data.py`):** `seed_database(db)` unconditionally inserted 6 synthetic `AssetModel` rows (`WEB-SRV-01`, `DESKTOP-001`, etc.), 3 synthetic `ForwarderModel` rows (`FWD-WIN-01`, `FWD-LINUX-01`, `FWD-TENANT2-01`) marked `status="ACTIVE"`, and 7 synthetic `ConnectorModel` rows marked `status="CONNECTED"` on every startup—even when `CYBERSHARK_ENV=production`.
- **Root Cause B (`data/events.jsonl`):** Pre-populated sample/test event lines in `data/events.jsonl` were loaded into `EventStore` on startup, making the Event Explorer show logs before any real device enrolled.
- **Remediation:** Gate all sample/demo device, connector, alert, and incident seeding strictly behind `settings.is_demo` (`CYBERSHARK_ENV=demo`). Production mode starts with **zero** fake devices, **zero** fake connectors, and **zero** synthetic events.

## 2. Problem 2: Forwarder Safety & Subprocess Execution
- **Root Cause (`cybershark_forwarder/collectors/windows_event_collector.py`):** Used `subprocess.run(["powershell", ...])` to query Windows Event Logs instead of native Win32 APIs (`wevtapi.dll`), creating unnecessary shell/PowerShell process overhead and security surface.
- **Remediation:** Replaced PowerShell subprocess invocation with native Win32 `ctypes.windll.wevtapi` (`EvtQuery`, `EvtNext`, `EvtRender`, `EvtClose`) — read-only, zero shell execution, zero remote command execution capability.

## 3. Problem 3: Logs After Revocation & Out-of-Sync Dashboards/Graphs
- **Root Cause A (`backend/api/routers/forwarders.py`):** `POST /api/v1/forwarders/{id}/revoke` set `status="REVOKED"` but did not wipe/rotate `auth_token_hash`, did not record `revoked_at`, did not terminate active WebSocket connections, and did not emit an immutable platform audit entry.
- **Root Cause B (`backend/api/routers/posture.py`):** `avg_precision = round(sum(r.precision_score for r in rules) / len(rules), 1)` threw `TypeError` when `precision_score` was `None` (real unmeasured state), and `mitre_coverage` returned a hardcoded 5-tactic list rather than computing from actual DB rules/alerts.
- **Remediation:** Enforced credential invalidation + WS disconnect + audit logging on revocation; separated `sourceType` provenance (`ENDPOINT_FORWARDER`, `WEB_APPLICATION`, `INTERNAL_PLATFORM_AUDIT`, etc.); fixed `posture.py` to compute real DB aggregations and return genuine zero-state counts when no active devices or events exist.
