# Built-in Detection Rules Catalog

_Generated from `backend/engine/rule_catalog.py`. Standards mappings are advisory._

| Rule | Name | ATT&CK | Severity | CERT-In category (6h candidate) | NIST CSF 2.0 | ISO 27001:2022 | CIS v8 |
|---|---|---|---|---|---|---|---|
| DET-AUTH-001 | Brute force / password spraying threshold | T1110.001, T1110.003 | medium-high | Unauthorised access of IT systems/data (review) | DE.CM-03, DE.AE-02 | A.8.5, A.8.16 | 5.2, 8.11 |
| DET-AUTH-002 | Successful logon after repeated failures | T1078 | high-critical | Unauthorised access of IT systems/data (yes) | DE.AE-02, RS.AN-03 | A.8.5, A.5.25 | 6.5, 8.11 |
| DET-PROC-001 | Suspicious process / script execution | T1059.001, T1059.003, T1059.005, T1218 | high-critical | Malicious code attacks (yes) | DE.CM-09, DE.AE-02 | A.8.7, A.8.16 | 10.7, 13.1 |
| DET-TAMPER-001 | Windows audit log cleared | T1070.001 | critical | Compromise of critical systems/information (yes) | DE.CM-09 | A.8.15, A.8.16 | 8.2, 8.11 |
| DET-XDR-001 | Process injection / LSASS credential access | T1003.001, T1055 | medium-critical | Compromise of critical systems/information (yes) | DE.CM-09, DE.AE-02 | A.8.7, A.8.16 | 10.7, 13.1 |
| DET-PERSIST-001 | Persistence / privileged account change | T1053.005, T1543.003, T1136.001, T1098 | medium-high | Unauthorised access of IT systems/data (review) | DE.CM-03, PR.AA-05 | A.8.2, A.8.16 | 5.4, 6.8 |
| DET-EDR-001 | Windows Defender threat detection | T1204.002 | high | Malicious code attacks (yes) | DE.CM-09 | A.8.7 | 10.1 |
| DET-FIM-001 | Critical file integrity tampering | T1098, T1053.003, T1574.006, T1505.003, T1554, T1003.003, T1003.002, T1565.001 | high | Compromise of critical systems/information (review) | DE.CM-09 | A.8.9, A.8.16 | 3.14, 8.11 |
| DET-NET-001 | Port scan / network sweep | T1046, T1595 | medium-high | Targeted scanning/probing of critical networks/systems (review) | DE.CM-01 | A.8.16, A.8.20 | 13.3 |
| DET-WATCHLIST-001 | Watchlist IOC match | T1071 | high | Compromise of critical systems/information (review) | DE.AE-02, ID.RA-02 | A.5.7, A.8.16 | 13.1 |
| DET-TI-001 | Threat-intelligence IOC match | T1071.001 | per-indicator | Compromise of critical systems/information (review) | DE.AE-02, ID.RA-02 | A.5.7 | 13.1 |

## Per-rule detail

### DET-AUTH-001 — Brute force / password spraying threshold
- **Tactic:** Credential Access
- **Data sources:** Windows 4625, Linux auth/sshd, IdP sign-in failures
- **Logic:** >=5 failed auths per user or per source IP in 600s; >=3 distinct accounts from one IP => spray (T1110.003)
- **Known false positives:** User lock-outs, expired service-account passwords, mis-configured scheduled jobs.
- **Tuning:** Single user + single internal IP + <10 failures is downgraded to medium. Add allowlists via suppression filters.

### DET-AUTH-002 — Successful logon after repeated failures
- **Tactic:** Initial Access
- **Data sources:** Windows 4624/4625, Linux auth/sshd
- **Logic:** >=5 failures then success for the same user/IP within 600s; critical if external source or >=10 failures
- **Known false positives:** Forgotten passwords retried then correct (fewer than 5 attempts are ignored).
- **Tuning:** Raise SEQ_MIN_FAILS for noisy estates. Always verify the success source against the user's baseline.

### DET-PROC-001 — Suspicious process / script execution
- **Tactic:** Execution
- **Data sources:** Sysmon 1, Windows 4688 + command line, EDR process telemetry
- **Logic:** Encoded PowerShell (-e/-enc prefixes, not -Encoding), IEX, DownloadString, mimikatz modules, vssadmin delete shadows, Office/script host spawning a shell
- **Known false positives:** Legitimate admin scripts using encoded commands; backup software using vssadmin.
- **Tuning:** Suppress by host/command via add_suppression_filter('DET-PROC-001', field, value).

### DET-TAMPER-001 — Windows audit log cleared
- **Tactic:** Defense Evasion
- **Data sources:** Windows 1102 (Security), 104 (System)
- **Logic:** Event 1102 / 104 from Windows log sources
- **Known false positives:** Planned log maintenance (rare; should be change-controlled).
- **Tuning:** Suppress per host during approved maintenance windows.

### DET-XDR-001 — Process injection / LSASS credential access
- **Tactic:** Credential Access / Privilege Escalation
- **Data sources:** Sysmon 8, 10, 25
- **Logic:** Sysmon 10 on lsass.exe with PROCESS_VM_READ from a non-trusted accessor; Sysmon 8 from untrusted source (medium; high vs sensitive targets); Sysmon 25
- **Known false positives:** AV/EDR agents, debuggers, installers (trusted-accessor list verifies image PATH when present).
- **Tuning:** Extend trusted accessors; ensure Sysmon logs SourceImage and GrantedAccess (otherwise unknown access is treated as suspicious).

### DET-PERSIST-001 — Persistence / privileged account change
- **Tactic:** Persistence
- **Data sources:** Windows 4698, 7045, 4697, 4720, 4728, 4732, 4756
- **Logic:** Technique chosen per event ID; SYSTEM/machine-account scheduled tasks ignored; privileged-group additions are high
- **Known false positives:** Routine onboarding, patching and software deployment.
- **Tuning:** Allowlist change-management service accounts; correlate with tickets.

### DET-EDR-001 — Windows Defender threat detection
- **Tactic:** Execution
- **Data sources:** Defender 1116, 1117, 1119
- **Logic:** Defender malware detection / action events
- **Known false positives:** Test files (EICAR), red-team exercises.
- **Tuning:** Suppress by host during authorised tests.

### DET-FIM-001 — Critical file integrity tampering
- **Tactic:** Persistence / Credential Access / Impact
- **Data sources:** FIM / syscheck
- **Logic:** Add/modify/delete on critical paths (prefix match for /bin,/sbin,/usr/bin,/usr/sbin,/var/www); technique chosen by path class
- **Known false positives:** Package updates, web deployments, configuration management runs.
- **Tuning:** Suppress deployment users/hosts; require change-ticket correlation.

### DET-NET-001 — Port scan / network sweep
- **Tactic:** Discovery (internal) / Reconnaissance (external)
- **Data sources:** Firewall / IDS / flow logs
- **Logic:** >=15 distinct ports on one destination, or >=30 destination hosts, from one source within 60s; internal=high, external=medium
- **Known false positives:** Authorised vulnerability scanners, monitoring systems.
- **Tuning:** Allowlist scanner IPs: add_suppression_filter('DET-NET-001','sourceIp',<scanner ip>).

### DET-WATCHLIST-001 — Watchlist IOC match
- **Tactic:** Command and Control
- **Data sources:** Any enriched event
- **Logic:** Event matched an active tenant watchlist entry
- **Known false positives:** Stale or low-quality indicators; shared-hosting IPs.
- **Tuning:** Expire indicators; prefer indicators with confidence scores. C2 tactic is an assumption - validate.

### DET-TI-001 — Threat-intelligence IOC match
- **Tactic:** Command and Control
- **Data sources:** Any event with src/dst IP or file hash
- **Logic:** Exact IP or SHA-256 match against threat intel store
- **Known false positives:** Recycled infrastructure and stale feeds.
- **Tuning:** Age out indicators; weight by feed confidence.
