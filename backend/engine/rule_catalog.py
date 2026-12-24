"""
Built-in detection rule catalog: ATT&CK, standards mapping, FP guidance and tuning notes per rule.
Every rule_id emitted by DetectionEngine MUST have an entry (enforced by tests/test_rule_catalog.py).
Standards references are advisory mappings - validate with your compliance owner.
"""
from __future__ import annotations

from typing import Any, Dict, List

CATALOG: Dict[str, Dict[str, Any]] = {
    "DET-AUTH-001": {
        "name": "Brute force / password spraying threshold",
        "tactic": "Credential Access", "techniques": ["T1110.001", "T1110.003"],
        "severity": "medium-high", "dataSources": ["Windows 4625", "Linux auth/sshd", "IdP sign-in failures"],
        "logic": f">=5 failed auths per user or per source IP in 600s; >=3 distinct accounts from one IP => spray (T1110.003)",
        "falsePositives": "User lock-outs, expired service-account passwords, mis-configured scheduled jobs.",
        "tuning": "Single user + single internal IP + <10 failures is downgraded to medium. Add allowlists via suppression filters.",
        "certIn": {"category": "Unauthorised access of IT systems/data", "sixHourCandidate": False},
        "nistCsf2": ["DE.CM-03", "DE.AE-02"], "iso27001_2022": ["A.8.5", "A.8.16"], "cisV8": ["5.2", "8.11"],
    },
    "DET-AUTH-002": {
        "name": "Successful logon after repeated failures",
        "tactic": "Initial Access", "techniques": ["T1078"], "severity": "high-critical",
        "dataSources": ["Windows 4624/4625", "Linux auth/sshd"],
        "logic": ">=5 failures then success for the same user/IP within 600s; critical if external source or >=10 failures",
        "falsePositives": "Forgotten passwords retried then correct (fewer than 5 attempts are ignored).",
        "tuning": "Raise SEQ_MIN_FAILS for noisy estates. Always verify the success source against the user's baseline.",
        "certIn": {"category": "Unauthorised access of IT systems/data", "sixHourCandidate": True},
        "nistCsf2": ["DE.AE-02", "RS.AN-03"], "iso27001_2022": ["A.8.5", "A.5.25"], "cisV8": ["6.5", "8.11"],
    },
    "DET-PROC-001": {
        "name": "Suspicious process / script execution",
        "tactic": "Execution", "techniques": ["T1059.001", "T1059.003", "T1059.005", "T1218"], "severity": "high-critical",
        "dataSources": ["Sysmon 1", "Windows 4688 + command line", "EDR process telemetry"],
        "logic": "Encoded PowerShell (-e/-enc prefixes, not -Encoding), IEX, DownloadString, mimikatz modules, vssadmin delete shadows, Office/script host spawning a shell",
        "falsePositives": "Legitimate admin scripts using encoded commands; backup software using vssadmin.",
        "tuning": "Suppress by host/command via add_suppression_filter('DET-PROC-001', field, value).",
        "certIn": {"category": "Malicious code attacks", "sixHourCandidate": True},
        "nistCsf2": ["DE.CM-09", "DE.AE-02"], "iso27001_2022": ["A.8.7", "A.8.16"], "cisV8": ["10.7", "13.1"],
    },
    "DET-TAMPER-001": {
        "name": "Windows audit log cleared",
        "tactic": "Defense Evasion", "techniques": ["T1070.001"], "severity": "critical",
        "dataSources": ["Windows 1102 (Security), 104 (System)"], "logic": "Event 1102 / 104 from Windows log sources",
        "falsePositives": "Planned log maintenance (rare; should be change-controlled).",
        "tuning": "Suppress per host during approved maintenance windows.",
        "certIn": {"category": "Compromise of critical systems/information", "sixHourCandidate": True},
        "nistCsf2": ["DE.CM-09"], "iso27001_2022": ["A.8.15", "A.8.16"], "cisV8": ["8.2", "8.11"],
    },
    "DET-XDR-001": {
        "name": "Process injection / LSASS credential access",
        "tactic": "Credential Access / Privilege Escalation", "techniques": ["T1003.001", "T1055"], "severity": "medium-critical",
        "dataSources": ["Sysmon 8, 10, 25"],
        "logic": "Sysmon 10 on lsass.exe with PROCESS_VM_READ from a non-trusted accessor; Sysmon 8 from untrusted source (medium; high vs sensitive targets); Sysmon 25",
        "falsePositives": "AV/EDR agents, debuggers, installers (trusted-accessor list verifies image PATH when present).",
        "tuning": "Extend trusted accessors; ensure Sysmon logs SourceImage and GrantedAccess (otherwise unknown access is treated as suspicious).",
        "certIn": {"category": "Compromise of critical systems/information", "sixHourCandidate": True},
        "nistCsf2": ["DE.CM-09", "DE.AE-02"], "iso27001_2022": ["A.8.7", "A.8.16"], "cisV8": ["10.7", "13.1"],
    },
    "DET-PERSIST-001": {
        "name": "Persistence / privileged account change",
        "tactic": "Persistence", "techniques": ["T1053.005", "T1543.003", "T1136.001", "T1098"], "severity": "medium-high",
        "dataSources": ["Windows 4698, 7045, 4697, 4720, 4728, 4732, 4756"],
        "logic": "Technique chosen per event ID; SYSTEM/machine-account scheduled tasks ignored; privileged-group additions are high",
        "falsePositives": "Routine onboarding, patching and software deployment.",
        "tuning": "Allowlist change-management service accounts; correlate with tickets.",
        "certIn": {"category": "Unauthorised access of IT systems/data", "sixHourCandidate": False},
        "nistCsf2": ["DE.CM-03", "PR.AA-05"], "iso27001_2022": ["A.8.2", "A.8.16"], "cisV8": ["5.4", "6.8"],
    },
    "DET-EDR-001": {
        "name": "Windows Defender threat detection",
        "tactic": "Execution", "techniques": ["T1204.002"], "severity": "high",
        "dataSources": ["Defender 1116, 1117, 1119"], "logic": "Defender malware detection / action events",
        "falsePositives": "Test files (EICAR), red-team exercises.", "tuning": "Suppress by host during authorised tests.",
        "certIn": {"category": "Malicious code attacks", "sixHourCandidate": True},
        "nistCsf2": ["DE.CM-09"], "iso27001_2022": ["A.8.7"], "cisV8": ["10.1"],
    },
    "DET-FIM-001": {
        "name": "Critical file integrity tampering",
        "tactic": "Persistence / Credential Access / Impact", "techniques": ["T1098", "T1053.003", "T1574.006", "T1505.003", "T1554", "T1003.003", "T1003.002", "T1565.001"],
        "severity": "high", "dataSources": ["FIM / syscheck"],
        "logic": "Add/modify/delete on critical paths (prefix match for /bin,/sbin,/usr/bin,/usr/sbin,/var/www); technique chosen by path class",
        "falsePositives": "Package updates, web deployments, configuration management runs.",
        "tuning": "Suppress deployment users/hosts; require change-ticket correlation.",
        "certIn": {"category": "Compromise of critical systems/information", "sixHourCandidate": False},
        "nistCsf2": ["DE.CM-09"], "iso27001_2022": ["A.8.9", "A.8.16"], "cisV8": ["3.14", "8.11"],
    },
    "DET-NET-001": {
        "name": "Port scan / network sweep",
        "tactic": "Discovery (internal) / Reconnaissance (external)", "techniques": ["T1046", "T1595"], "severity": "medium-high",
        "dataSources": ["Firewall / IDS / flow logs"],
        "logic": ">=15 distinct ports on one destination, or >=30 destination hosts, from one source within 60s; internal=high, external=medium",
        "falsePositives": "Authorised vulnerability scanners, monitoring systems.",
        "tuning": "Allowlist scanner IPs: add_suppression_filter('DET-NET-001','sourceIp',<scanner ip>).",
        "certIn": {"category": "Targeted scanning/probing of critical networks/systems", "sixHourCandidate": False},
        "nistCsf2": ["DE.CM-01"], "iso27001_2022": ["A.8.16", "A.8.20"], "cisV8": ["13.3"],
    },
    "DET-WATCHLIST-001": {
        "name": "Watchlist IOC match",
        "tactic": "Command and Control", "techniques": ["T1071"], "severity": "high",
        "dataSources": ["Any enriched event"], "logic": "Event matched an active tenant watchlist entry",
        "falsePositives": "Stale or low-quality indicators; shared-hosting IPs.",
        "tuning": "Expire indicators; prefer indicators with confidence scores. C2 tactic is an assumption - validate.",
        "certIn": {"category": "Compromise of critical systems/information", "sixHourCandidate": False},
        "nistCsf2": ["DE.AE-02", "ID.RA-02"], "iso27001_2022": ["A.5.7", "A.8.16"], "cisV8": ["13.1"],
    },
    "DET-TI-001": {
        "name": "Threat-intelligence IOC match",
        "tactic": "Command and Control", "techniques": ["T1071.001"], "severity": "per-indicator",
        "dataSources": ["Any event with src/dst IP or file hash"], "logic": "Exact IP or SHA-256 match against threat intel store",
        "falsePositives": "Recycled infrastructure and stale feeds.", "tuning": "Age out indicators; weight by feed confidence.",
        "certIn": {"category": "Compromise of critical systems/information", "sixHourCandidate": False},
        "nistCsf2": ["DE.AE-02", "ID.RA-02"], "iso27001_2022": ["A.5.7"], "cisV8": ["13.1"],
    },
}


def rule_ids() -> List[str]:
    return sorted(CATALOG)


def to_markdown() -> str:
    lines = ["# Built-in Detection Rules Catalog", "",
             "_Generated from `backend/engine/rule_catalog.py`. Standards mappings are advisory._", "",
             "| Rule | Name | ATT&CK | Severity | CERT-In category (6h candidate) | NIST CSF 2.0 | ISO 27001:2022 | CIS v8 |",
             "|---|---|---|---|---|---|---|---|"]
    for rid, r in CATALOG.items():
        lines.append(f"| {rid} | {r['name']} | {', '.join(r['techniques'])} | {r['severity']} | "
                     f"{r['certIn']['category']} ({'yes' if r['certIn']['sixHourCandidate'] else 'review'}) | "
                     f"{', '.join(r['nistCsf2'])} | {', '.join(r['iso27001_2022'])} | {', '.join(r['cisV8'])} |")
    lines += ["", "## Per-rule detail", ""]
    for rid, r in CATALOG.items():
        lines += [f"### {rid} — {r['name']}", f"- **Tactic:** {r['tactic']}", f"- **Data sources:** {', '.join(r['dataSources'])}",
                  f"- **Logic:** {r['logic']}", f"- **Known false positives:** {r['falsePositives']}", f"- **Tuning:** {r['tuning']}", ""]
    return "\n".join(lines)
