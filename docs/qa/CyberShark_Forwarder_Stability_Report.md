# CyberShark Defense — Forwarder Collection, Lifecycle & 60-Minute Stability Report

**Evidence Artifacts:**
- [soak_60min_results.json](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/qa/soak_60min_results.json) (Wave 2 — Uninterrupted `3,639.38s` / `60.66 min` soak + `302.07s` outage + Windows OS + WSL2 `systemd/journald` + 3 `os.replace` rotations)
- [windows_host_log_probe.json](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/qa/windows_host_log_probe.json)
- [forwarder_lifecycle_rss.json](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/qa/forwarder_lifecycle_rss.json)
- [forwarder_and_load_results.json](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/qa/forwarder_and_load_results.json)

---

## 1. Real Host Log Collection Verification (Windows OS EventLogs & Linux WSL2 `systemd/journald`)

| Log Channel / Source | Measured Result | Honest Disposition |
|---|---|---|
| `Windows/System`, `Windows/Application`, `Windows/Setup` | Collected live during 60.66m soak (`15`, `16`, `5` events) + earlier probe (`20+20`) | **LIVE VERIFIED** |
| `Windows/Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational` | Collected live during 60.66m soak (`5`, `5` events) + earlier probe (`20+20`) | **LIVE VERIFIED** |
| `Microsoft-Windows-Windows Defender/Operational`, `Firewall`, `WMI-Activity/Operational`, `TerminalServices-LocalSessionManager/Operational` | Collected live during 60.66m soak (`10`, `5`, `62`, `12` events = **`135` total Windows OS EventLog events across 9 channels**) | **LIVE VERIFIED** |
| Linux `systemd/journald` via native `libsystemd.so.0` (`journal_native.py` inside WSL2 Ubuntu `6.18.58.1-microsoft-standard-WSL2`) | `580/580` events delivered (`178/178` traceable `logger` markers, `0` missing) over `3,639.69s` | **LIVE VERIFIED (WSL2 VM)** |
| `Microsoft-Windows-Sysmon/Operational` | Win32 error `15007` — channel absent on workstation | **`NOT APPLICABLE`** (Sysmon not installed) |
| `Windows/Security` | `Access denied reading 'Security'` under non-admin user | **`BLOCKED_PRIVILEGE`** (needs `Event Log Readers` / Admin elevation) |
| Independent Second Physical Host | Single physical Windows laptop available locally; WSL2 Ubuntu VM shares physical hardware | **`BLOCKED`** (NOT counted as separate physical machine) |

---

## 2. Uninterrupted 60.66-Minute Stability & Outage Recovery Soak (`soak_60min_results.json`)

Executed against isolated local FastAPI backend (`port 18192`) running two continuous real collectors simultaneously:
1. Windows Host `CyberSharkForwarder` (`FWD-E3A21A73`, Windows EventLog channels + rotating file tailer + SQLite `DiskBoundedQueue`)
2. Linux WSL2 Ubuntu `systemd/journald` + syslog forwarder (`FWD-E088FDC8`, native `libsystemd.so.0` cursor tailer + SQLite `DiskBoundedQueue`)

| Metric | Previous Wave 1 Soak | Final Wave 2 Soak (Post-Fix) |
|---|---:|---:|
| **Measured Uninterrupted Duration** | `182.32 s` (`3.0 min`) | **`3,639.38 s` (`60.66 min`)** |
| **Controlled Network / Server Outage Duration** | Brief restart in unit harness | **`302.07 s` (`5.03 min`: `1200.77s -> 1502.84s`)** |
| **Windows Traceable Rotating File Events (`seq=1..238`, 3 rotations)** | `25 + 25` synthetic rotation test | **`238 / 238` confirmed (`0` missing, `3` `os.replace` rotations)** |
| **Windows Real OS EventLog Events Delivered (`9` active channels)** | `80` in probe | **`135` live OS events** (`433` total Windows events, `0` dropped, `0` final pending) |
| **Windows Outage Queue High-Water Mark -> Final Pending** | `30 -> 0` | **`25` pending -> `0` drained cleanly** (`reconnectedAndDrainedCleanly: true`) |
| **Linux WSL2 `journald` Traceable Events (`seq=1..178`)** | Blocked / N/A in Wave 1 | **`178 / 178` confirmed (`0` missing; `580/580` total WSL2 events delivered)** |
| **Linux WSL2 Outage Heartbeat & Reconnect Verification** | N/A | **`17` failed heartbeats during outage -> `208` OK, `outageDetected: true`, `reconnectedAfterOutage: true`, peak `122` queued -> `0` pending** |
| **End-to-End Persistence & Duplicate Audit** | `534` delivered | **`1,013` persisted in JSONL == `1,013` API `/events` total, `0` duplicate event IDs** |
| **Network Gzip Compression** | `12.18x` on 50 homogeneous events | **Windows `3.27x` (`1,037,226 -> 316,915 B`) / WSL2 `2.44x` (`269,857 -> 110,670 B`)** |
| **Resource Telemetry (`59` samples across 60m)** | `50.84 MB` standalone RSS | **Server `74.41 MB` avg / `144.85 MB` peak RSS; Windows host harness `33.27 MB` avg / `53.20 MB` peak RSS (`5.85%` avg / `8.4%` peak CPU); WSL2 agent `50.24 MB` peak RSS** |

---

## 3. Forwarder Defects Exposed & Fixed During Wave 2 Soak Testing

1. **Historical EventLog Replay Storm (`cybershark_forwarder/collectors/windows_event_collector.py`):** Fresh forwarders without an existing bookmark queried `xpath="*"` (`EventRecordID=1`), replaying `450` ancient OS events per `1.5s` poll cycle and saturating queues during outages. **Fix:** Added `initial_backfill: Optional[int] = 5` tail initialization from `_get_latest_record_id(channel)` so fresh installs sample up to 5 recent events per active channel and tail live events cleanly thereafter.
2. **Closed SQLite Queue Crash (`cybershark_forwarder/buffer.py`):** Calling `DiskBoundedQueue.get_pending_count()` after `Forwarder.stop()` closed `self._conn` raised `AttributeError: 'NoneType' object has no attribute 'execute'`. **Fix:** Guarded `if self._conn is None: return 0`.
3. **Rotated File Sibling Tail Loss (`cybershark_forwarder/collectors/file_tailer.py`):** During `os.replace` rotation (`rot_log -> rot_log.1` + new empty `rot_log`) between poll ticks, `FileTailerCollector.collect()` saw `inode != self.last_inode` and immediately reset `offset = 0`, dropping trailing lines `seq = 60, 120, 180` discovered in our initial 60.67m soak run. **Fix:** Added `_find_rotated_sibling(self.last_inode)` and `_read_lines_from_handle(...)` to drain unread lines from the rotated sibling inode before resetting `offset = 0` on the new inode. Verified both via new unit test (`test_file_tailer_preserves_lines_across_os_replace_rotation`) and the second complete 60.66m uninterrupted soak (`0` missing out of `238` events across 3 rotations).

---

## 4. Token Rotation & Forwarder Suspension/Revocation (`forwarder_lifecycle_rss.json`)

- **Token Rotation:** Old token rejected (`HTTP 401`) | New token accepted (`HTTP 200`).
- **Lifecycle Controls (`Authorization: Bearer <agentToken>`):** `suspend` (`200`) -> heartbeat blocked (`403`); `unsuspend` (`200`) -> heartbeat restored (`200`); `revoke` (`200`) -> heartbeat permanently blocked (`403`).
