# CyberShark Defense — Foundational Connectivity, Forwarder Stability & Windows Telemetry Audit

This audit documents the verified code-level root causes behind:
1. Local endpoint disconnection after ~4–5 minutes (`FWD-E6C19BBF` `DISCONNECTED`, orphaned `forwarder_buffer/forwarder_state.json`).
2. Secondary LAN laptop inability to enroll or deliver telemetry over a local Wi-Fi / LAN subnet.
3. Incomplete Windows Event Log channel coverage and missing 5-level severity classification (`low` omitted; Sysmon & Security EventData fields flattened into raw text).

---

## 1. Confirmed Root Causes: Localhost-Only Binding & LAN Enrollment Failure (Friend's Laptop)

| File | Symbol / Lines | Confirmed Defect |
| :--- | :--- | :--- |
| `.env` | Lines `6–10` | Sets `CYBERSHARK_BACKEND_HOST=127.0.0.1`, `CYBERSHARK_PUBLIC_SERVER_URL=http://127.0.0.1:8080`, and `CYBERSHARK_INSTALLER_BASE_URL=http://127.0.0.1:8080`. Because `scripts/dev.js:32` reads `CYBERSHARK_BACKEND_HOST` directly, Uvicorn binds exclusively to `127.0.0.1:8080`, refusing LAN TCP connections from another laptop. |
| `backend/api/routers/forwarders.py` | `verify_installer_configuration` (`322–380`) | Line `325` gives `settings.PUBLIC_SERVER_URL` absolute priority over `request.base_url`. Even if accessed from a LAN IP, `generate_enrollment_token` (`464–494`) and `generate_onboarding_package` (`754–801`) always embed `http://127.0.0.1:8080` in the generated PowerShell/Linux installer commands, instructing the remote laptop to call its own loopback interface. |
| `backend/api/routers/forwarders.py` | `verify_installer_configuration` (`340–342`) | Rejects `CYBERSHARK_DEPLOYMENT_PROFILE=lan` with `INVALID_CONFIGURATION` unless HTTPS is used, while providing no server/UI mechanism to select detected LAN IPv4 addresses or generate LAN-targeted commands + Windows Firewall rules for TCP `8080`. |
| `src/pages/forwarders/ForwardersManagementPage.tsx` | `handleGenerateToken` (`73–81`), Modal (`305–485`) | Posts `apiClient.post('/forwarders/generate-token')` with no target host/mode option (`localhost` vs detected LAN IPv4 IP), giving operators no way in the Enrollment Center to target another laptop on LAN. |
| Host LAN interfaces (observed) | `socket.getaddrinfo(DESKTOP-3G3BHBB, None, AF_INET)` | Returned multiple IPv4 interfaces (`10.38.158.44`, `192.168.206.1`, `192.168.80.1`, `172.21.208.1` — including virtual Hyper-V/VMware/WSL adapters alongside the active Wi-Fi/LAN IP). No filtering/ranking helper exists to separate primary LAN IPv4 interfaces from virtual adapters. |

---

## 2. Confirmed Root Causes: 4–5 Minute Forwarder Disconnection

| File | Symbol / Lines | Confirmed Defect |
| :--- | :--- | :--- |
| `cybershark_forwarder/forwarder.py` | `CyberSharkForwarder.start` (`78–119`) | The main `while self.running:` loop has **no `try/except`** around `collect_once()`, `SystemCollector.get_metrics()`, `send_events()`, or `send_heartbeat()`. Any transient exception from an OS collector, malformed event, `psutil`, or `httpx` socket reset terminates the daemon process immediately. |
| `cybershark_forwarder/forwarder.py` | `CyberSharkForwarder.start` (`95–113`) | `self.last_heartbeat = now` on line `113` executes **unconditionally**, even when `self.client.send_heartbeat(metrics)` returns `False` (`hb_ok == False`). A single transient failure delays the next heartbeat attempt by another full `heartbeat_interval_seconds` (`30s`). |
| `cybershark_forwarder/client.py` | `ForwarderHTTPClient` (`17–131`) | Uses a single long-lived `httpx.Client(timeout=10.0)` with no transport-error recovery/client recreation on keep-alive reset (`TransportError`) and no detection of stale/revoked/unknown credentials (`401`/`403`/`404`). |
| `forwarder_buffer/forwarder_state.json` & `cybershark.db` | Observed runtime state | `forwarder_buffer/forwarder_state.json` stores `forwarder_id: "FWD-28E862A4"`, whereas `cybershark.db` contains `FWD-E6C19BBF` (`DISCONNECTED`, `events_delivered=500`). Because `scripts/dev.js:110` launches `cybershark_forwarder.forwarder` with no token and `ForwarderHTTPClient.enroll` (`38–46`) blindly trusts `forwarder_state.json` without verifying identity against the server, stale credentials produce continuous `404` failures. |
| `deploy/installers/install.ps1` | Lines `321–345` | In non-admin mode (`LogonType Interactive`), `New-ScheduledTaskAction` runs `cmd.exe /c run-forwarder.cmd` as a visible interactive console without `PYTHONUNBUFFERED=1` and without `DontStopIfIdle` / post-startup task health verification (`--once` succeeded first, then closing/stopping the background task leaves `FWD` to hit `AGENT_CONNECTED_TIMEOUT_SECONDS = 120` in ~2–5 minutes). |
| `backend/database/models.py` | `ForwarderModel.to_dict` (`356–373`) | Serializes UTC datetimes with `.isoformat()` without `"Z"` suffix (`"2026-11-28T15:22:26.672991"`). Browsers parse ISO timestamps without `"Z"` or offset as **local timezone**, causing client-side heartbeat age calculations to skew by timezone offset (e.g. +05:30). |
| `backend/api/routers/forwarders.py` | `heartbeat` (`163–166`) | Duplicate `if fwd.status == "SUSPENDED"` check (minor dead-code defect). `AGENT_CONNECTED_TIMEOUT_SECONDS = 120` marks devices `DISCONNECTED` after missing heartbeats for 2 minutes. |

---

## 3. Confirmed Root Causes: Windows Event Log Coverage & 5-Level Severity Gaps

| File | Symbol / Lines | Confirmed Defect |
| :--- | :--- | :--- |
| `cybershark_forwarder/config.py` | `ForwarderConfig.windows_channels` (`31–33`) | Hardcodes only 4 channels (`System`, `Application`, `Security`, `Microsoft-Windows-PowerShell/Operational`), omitting `Setup`, `Windows PowerShell`, `Microsoft-Windows-Sysmon/Operational`, `Windows Defender` / `Microsoft-Windows-Windows Defender/Operational`, `Microsoft-Windows-TaskScheduler/Operational`, `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`, `Microsoft-Windows-WMI-Activity/Operational`, `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`, and `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational`. |
| `cybershark_forwarder/forwarder.py` | `CyberSharkForwarder.__init__` (`44–50`) | Reads `config.collection_profile` (`basic`, `auth`, `advanced_edr`, `server_security`, `custom`) from CLI `--profile`, **but never passes profile-derived channels** to `WindowsEventLogCollector`. |
| `cybershark_forwarder/collectors/windows_event_collector.py` | `WindowsEventLogCollector._level_to_severity` (`113–124`) | Maps Win32 `Level` only to `critical` (`1`), `high` (`2`), `medium` (`3`), `info` (everything else). **`low` is completely absent**, and security context (EventID, failure status, LogonType, privilege, process/script behavior) is ignored, causing arbitrary/flat severity assignment. |
| `cybershark_forwarder/collectors/windows_event_collector.py` | `WindowsEventLogCollector._parse_event_xml` (`162–225`) | Flattens XML `<EventData>` into a 600-character raw string without extracting normalized structured fields needed for SIEM/XDR detection (`ProcessId`, `ParentProcessId`, `Image`, `ParentImage`, `CommandLine`, `User`, `TargetUserName`, `IpAddress`, `SourceIp`, `DestinationIp`, `DestinationPort`, `QueryName`, `TargetFilename`, `Hashes`, `LogonType`, `ServiceName`). |
| `cybershark_forwarder/collectors/windows_event_collector.py` | `collect` (`227–297`) | Does not enumerate installed channels (`EvtOpenChannelEnum`), does not check whether `Microsoft-Windows-Sysmon/Operational` is installed vs absent, and caps `max_events_per_poll = 50` across a fixed static list. |
| Process / Network Endpoint Telemetry | `cybershark_forwarder/collectors/` | No bounded snapshot collector exists for active TCP/UDP connections, listening ports, or running processes (distinct from real-time Event/Sysmon streams and clearly tagged as snapshot telemetry). |

---

## 4. Prioritized Remediation Order

1. **LAN & Gateway Connectivity Fix**: Bind Uvicorn on `0.0.0.0:8080`, add smart LAN IPv4 ranking + `serverUrlOverride` support on enrollment endpoints, allow HTTP on private LAN when configured or selected (`local`/`lan`), update Enrollment Modal with Local vs LAN IPv4 target selector + copyable Windows Firewall rule (`New-NetFirewallRule`), and fix UTC `"Z"` serialization in `ForwarderModel.to_dict()`.
2. **Forwarder Stability & Anti-Disconnect Fix**: Harden `CyberSharkForwarder.start()` loop and `ForwarderHTTPClient` with full exception isolation, transport-reset retry, immediate heartbeat retry on transient failure, explicit server state verification / stale-state handling (`401`/`403`/`404`), hidden reliable Scheduled Task runner (`pythonw.exe` fallback + `-DontStopOnIdleEnd` + `PYTHONUNBUFFERED=1`), and uptime/CPU/memory/username heartbeats.
3. **Full Windows Log Collection & 5-Tier Severity Classification**: Upgrade `WindowsEventLogCollector` with dynamic channel discovery (`EvtOpenChannelEnum`), all 14 Windows security/system/EDR channels, full Sysmon Event ID 1–29 + Windows Security Event IDs `4624–7045` XML parsing, Sysmon availability reporting, bounded `SystemSnapshotCollector`, and deterministic 5-level severity classifier (`info`, `low`, `medium`, `high`, `critical`) with severity explanation, risk score, and confidence.
4. **Detection / XDR / UEBA / TI / SOAR / AI-MCP / Live Dashboard Audits & Wiring**: Completed sequentially after Phases 1–5 are verified passing end-to-end.
