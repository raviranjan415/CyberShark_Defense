# CyberShark Defense — Connectivity, Agent Stability, Windows Collector & SIEM Wiring Summary

## 1. Root-Cause Fixes Delivered

### A. Multi-Laptop LAN Enrollment & Gateway Reachability (Friend's Laptop)
- **`.env` & `.env.example` & `scripts/dev.js`**:
  - Switched `CYBERSHARK_BACKEND_HOST` from loopback `127.0.0.1` to `0.0.0.0` so Uvicorn accepts incoming connections from secondary LAN laptops on TCP port `8080`, and cleared hardcoded `127.0.0.1` overrides in `CYBERSHARK_PUBLIC_SERVER_URL` / `CYBERSHARK_INSTALLER_BASE_URL`.
  - Updated `scripts/dev.js` to load `.env` automatically on startup so running `npm run dev` or `start.bat` honors LAN binding cleanly.
- **`backend/config.py`**:
  - Added `is_private_lan_host()`, `detect_lan_ipv4_candidates()`, and `detect_primary_lan_ip()` ranking physical Wi-Fi/Ethernet IPv4 interfaces ahead of virtual adapters (`VMnet`, `vEthernet`, `VirtualBox`, `WSL`) and excluding loopback (`127.x`) and APIPA (`169.254.x`) addresses.
  - Populated `BACKEND_CORS_ORIGINS` and `TRUSTED_HOSTS` dynamically across detected LAN IPv4 addresses and hostnames.
- **`backend/api/routers/forwarders.py` & `backend/database/models.py`**:
  - Added `targetScope` (`local` / `lan` / `custom`) and `serverUrl` selection to `POST /api/v1/forwarders/generate-token` and `POST /api/v1/forwarders/onboarding/package` while preserving backwards compatibility with empty-body calls.
  - Added `lanCandidates`, `primaryLanIp`, `localServerUrl`, `recommendedLanServerUrl`, `firewallRuleCommand`, and `lanGuidance` to installer diagnostics; rewrites `0.0.0.0` bind addresses so remote scripts never receive `0.0.0.0`.
  - Added `_format_utc_iso` / `_utc_iso` helpers across `ForwarderModel.to_dict()` and token responses to emit strict trailing `"Z"` UTC timestamps without local-timezone drift or `+00:00Z` formatting defects.
- **`src/pages/forwarders/ForwardersManagementPage.tsx`**:
  - Added a Target Endpoint Reachability selector (`LAN / Remote Laptop` vs `This PC (127.0.0.1)` + interface dropdown) and copyable Windows Firewall allow command (`New-NetFirewallRule`) directly inside the Enrollment Modal while preserving the existing UI design and layout.

### B. Elimination of 4–5 Minute Agent Disconnections
- **`cybershark_forwarder/forwarder.py`**:
  - Wrapped every collector poll in per-collector `try/except` blocks and the outer `while self.running:` daemon loop in resilient error recovery (`loop_errors`) so transient exceptions never terminate the agent.
  - Added rotating agent logs (`forwarder.agent.log`), `--state-file` CLI argument, `uptimeSeconds` / `osUser` / `channelStatus` heartbeat telemetry, rapid 5-second retry when `send_heartbeat()` fails (instead of waiting another full interval), and multi-batch backlog draining (up to 10 batches per cycle).
- **`cybershark_forwarder/client.py`**:
  - Added `verify_cached_identity()` on startup so stale/orphaned `forwarder_state.json` files (e.g., server DB reset or removed forwarder ID) are diagnosed cleanly (`UNREGISTERED`) rather than looping silently.
  - Added `_reset_client()` for `httpx.Client` transport error recovery (`httpx.TransportError`) on keep-alive socket resets and server reloads while preserving subclassed `TestClient` instances in tests.
- **`deploy/installers/install.ps1`**:
  - Launches `$InstallDir\venv\Scripts\pythonw.exe` silently when available (with hidden PowerShell wrapper fallback + `PYTHONUNBUFFERED=1`), configures Scheduled Task flags `-DontStopOnIdleEnd -StartWhenAvailable -RestartCount 999`, and verifies Scheduled Task state after startup.

### C. Full 14-Channel Windows Collector, Sysmon 1–29 XML Parser & 5-Level Severity Engine
- **`cybershark_forwarder/collectors/windows_event_collector.py` & `cybershark_forwarder/config.py`**:
  - Added dynamic channel enumeration via Win32 `EvtOpenChannelEnum` / `EvtNextChannelPath` (`wevtapi.dll`) and expanded default Windows collection across all 14 enterprise security/system channels (`Security`, `System`, `Application`, `Setup`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational`, `Windows Defender`, `Microsoft-Windows-Windows Defender/Operational`, `Microsoft-Windows-TaskScheduler/Operational`, `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`, `Microsoft-Windows-WMI-Activity/Operational`, `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`, `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational`).
  - Wired CLI `--profile` via `resolve_windows_channels_for_profile()`.
  - Upgraded XML `<System>`, `<EventData>`, and `<UserData>` parsing with Sysmon Events `1–29` and Windows Security Events `104–7045` semantic naming, collision-free per-channel SHA-1 ID slugs, structured field normalization (`user`, `sourceIp`, `destinationIp`, `destinationPort`, `image`, `parentImage`, `targetImage`, `processId`, `parentProcessId`, `commandLine`, `queryName`, `targetFilename`, `hashes`, `logonType`, `serviceName`), and honest `sysmonInstalled` / `unavailableChannels` / `permissionErrors` diagnostics.
- **`cybershark_forwarder/severity.py` & `backend/engine/event_store.py`**:
  - Implemented deterministic 5-level security severity classification (`info`, `low`, `medium`, `high`, `critical`) returning `severityLabel`, `riskScore`, `confidence`, and `severityReason`, plus consistent `normalize_severity_level()` normalization in `EventStore`.
- **`cybershark_forwarder/collectors/snapshot_collector.py`**:
  - Added bounded `SystemSnapshotCollector` emitting periodic 60s host process and TCP/UDP socket inventory snapshots (`telemetryKind: "snapshot"`).

### D. End-to-End SIEM / XDR / Posture / AI Integration
- **`backend/api/routers/forwarders.py`**: Automatically syncs enrolled forwarders into `AssetModel` (`assigned_asset_id`) so enrolled Windows/Linux endpoints appear live in Asset Inventory.
- **`backend/engine/detection_engine.py` & `backend/api/routers/events.py`**: Added `DET-TAMPER-001` (`1102`/`104`), `DET-XDR-001` (Sysmon `8`/`10` `lsass.exe`/`25`), `DET-PERSIST-001` (`4698`/`7045`/`4697`/`4720`/`4728`/`4732`/`4756`), and `DET-EDR-001` (`1116`/`1117`/`1119`), wired `commandLine`/`parentImage`/`targetImage` evaluation, and incremented matching asset risk scores when real alerts fire.
- **`backend/api/routers/posture.py` & `backend/api/routers/system_health.py` & `backend/database/models.py`**: Fixed `TELEMETRY_ACTIVE` forwarder counting, computed real forwarder buffer utilization instead of hardcoded `1.8%`, removed hardcoded dummy `vulnerabilityCount` from `AssetModel.to_dict()`, and wired `detection_engine.process_event()` into `POST /api/v1/events/ingest`.
- **`backend/engine/ai_analyst.py` & `backend/api/routers/ai.py`**: Enforced tenant isolation across incident/asset/event queries and eliminated fallback cross-tenant/unrelated MITRE lists.

---

## 2. How to Connect This Laptop + a Friend's Laptop Over LAN

1. Start CyberShark Defense Gateway + Console on Host Laptop (`start.bat` or `npm run dev`).
2. Allow inbound TCP port `8080` once in elevated PowerShell on the Host Laptop:
   ```powershell
   New-NetFirewallRule -DisplayName "CyberShark Defense Gateway (8080)" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
   ```
3. Open **Forwarder Management Center -> Generate Enrollment Token**:
   - Select **This PC (127.0.0.1)** for local enrollment, or **LAN / Remote Laptop** (selecting the primary Wi-Fi/Ethernet IP, e.g., `10.38.158.44`).
   - Run the generated PowerShell command on the target Windows laptop (or Bash command on Linux).
4. Note for existing stale local state on this workspace: if `forwarder_buffer/forwarder_state.json` holds an orphaned forwarder ID (`FWD-28E862A4` not present in `cybershark.db`), either delete `forwarder_buffer/forwarder_state.json` or enroll once with a freshly generated token (`-Token ...`).
