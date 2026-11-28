# CyberShark Defense — Detection & Correlation Engine

## 1. Principles of Real Detection
CyberShark Defense enforces deterministic security controls as the foundational detection layer. AI does not replace rule-based detections; rather, deterministic rules establish ground-truth security violations, while AI provides contextual correlation, triage explanation, and uncertainty assessment.

---

## 2. Core Detection Scenarios

### Rule 1: Brute Force Authentication Anomalies (Rule ID: `DET-AUTH-001`)
- **Tactic / Technique**: Credential Access / Brute Force (`T1110.001`)
- **Condition**: $\ge 5$ failed authentications (`event_type` = `authentication_failure` or `Failed Login`) from the same `source_ip` or targeting the same `user` within a sliding window of 300 seconds (5 minutes).
- **Severity**: `high`
- **Evidence Produced**: List of all offending event IDs, source IP, targeted username, failure count.

### Rule 2: Successful Login After Multiple Failures (Rule ID: `DET-AUTH-002`)
- **Tactic / Technique**: Initial Access / Valid Accounts (`T1078.002`)
- **Condition**: Successful authentication (`event_type` = `authentication_success` or `SSH Session Authenticated`) occurring within 600 seconds after $\ge 3$ consecutive failures from the identical `source_ip`.
- **Severity**: `critical`
- **Mitigation/Alert**: Immediately flags potential compromised credentials; links both the failed attempts and the successful session as primary evidence.

### Rule 3: Suspicious Process Execution (Rule ID: `DET-PROC-001`)
- **Tactic / Technique**: Execution / Command and Scripting Interpreter: PowerShell (`T1059.001`)
- **Condition**: Process creation events where command line or process name contains high-risk patterns:
  - `-enc`, `-encodedcommand`, `bypass`, `downloadstring`, `iex`, `Invoke-Expression`
  - `certutil -urlcache`, `vssadmin delete shadows`
  - `whoami /priv`, `mimikatz`
- **Severity**: `critical`
- **Evidence Produced**: Hostname, process name, parent process, command line, user context, SHA-256 hash.

### Rule 4: Network Port Scan Sweep (Rule ID: `DET-NET-001`)
- **Tactic / Technique**: Reconnaissance / Network Service Discovery (`T1046`)
- **Condition**: $\ge 15$ connection attempts to distinct destination ports from the same `source_ip` within 60 seconds.
- **Severity**: `high`
- **Evidence Produced**: Source IP, targeted destination IP, list of targeted ports.

### Rule 5: Suspicious Outbound Connection on High Ports (Rule ID: `DET-NET-002`)
- **Tactic / Technique**: Command and Control / Non-Standard Port (`T1571`)
- **Condition**: Outbound connection to external non-RFC1918 IP address over unusual ports (e.g., 4444, 1337, 8888, 6667) or unexpected server outbound traffic.
- **Severity**: `medium` to `high`

---

## 3. Correlation & Alert Deduplication
- Multiple events matching the same attack thread (e.g., same source IP and host within 30 minutes) are correlated into a single parent `Incident`.
- Alert deduplication suppresses duplicate alerts if a rule fired within the deduplication window (default 120 seconds) for the same key entity.
- Every alert explicitly references its supporting `evidence_ids`.
