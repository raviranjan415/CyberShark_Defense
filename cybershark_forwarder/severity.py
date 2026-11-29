from typing import Any, Dict, Iterable, Tuple

SEVERITY_LABELS: Dict[str, str] = {
    "info": "INFORMATIONAL",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}

SUSPICIOUS_PROC_MARKERS = (
    "powershell",
    "pwsh",
    "cmd.exe",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "wmic",
    "cscript",
    "wscript",
    "schtasks",
    "sc.exe",
    "net.exe",
    "net1.exe",
    "nltest",
    "whoami",
    "vssadmin",
    "bcdedit",
    "wbadmin",
)

CRITICAL_CMD_MARKERS = (
    "-encodedcommand",
    " -enc ",
    "frombase64string",
    "invoke-mimikatz",
    "sekurlsa",
    "vssadmin delete shadows",
    "bcdedit /set",
    "recoveryenabled no",
    "downloadstring(",
    "iex(",
    "invoke-expression",
    "lsass.dmp",
    "procdump",
)

BENIGN_PRIV_ACCOUNTS = {
    "system",
    "local service",
    "network service",
    "nt authority\\system",
    "nt authority\\local service",
    "nt authority\\network service",
}


def normalize_severity_level(value: Any, default: str = "info") -> str:
    """Normalize arbitrary severity strings/levels into the canonical 5-tier scale."""
    if value is None:
        return default
    raw = str(value).strip().lower()
    mapping = {
        "critical": "critical",
        "crit": "critical",
        "1": "critical",
        "high": "high",
        "error": "high",
        "err": "high",
        "2": "high",
        "medium": "medium",
        "med": "medium",
        "moderate": "medium",
        "3": "medium",
        "low": "low",
        "warning": "low",
        "warn": "low",
        "minor": "low",
        "info": "info",
        "informational": "info",
        "information": "info",
        "verbose": "info",
        "debug": "info",
        "notice": "info",
        "4": "info",
        "5": "info",
        "0": "info",
    }
    return mapping.get(raw, default)


def _contains_any(text: str, markers: Iterable[str]) -> bool:
    return any(m in text for m in markers)


def classify_windows_event_severity(
    *,
    channel: str,
    event_id: int,
    win_level: int = 4,
    fields: Dict[str, Any] | None = None,
    raw_text: str = "",
) -> Tuple[str, str, int, float, str]:
    """
    Deterministic 5-tier Windows & Sysmon severity classifier.
    Returns (severity, severityLabel, riskScore, confidence, severityReason).
    """
    fields = fields or {}
    chan_low = (channel or "").lower()
    cmd = str(fields.get("commandLine") or "").lower()
    image = str(fields.get("image") or fields.get("processName") or "").lower()
    parent_image = str(fields.get("parentImage") or "").lower()
    target_image = str(fields.get("targetImage") or "").lower()
    target_file = str(fields.get("targetFilename") or "").lower()
    target_object = str(fields.get("targetObject") or "").lower()
    user = str(fields.get("user") or "").lower()
    status_hex = str(fields.get("status") or fields.get("subStatus") or "").lower()
    service_name = str(fields.get("serviceName") or "").lower()
    combined = f"{raw_text} {cmd} {image} {target_object}".lower()

    # 1. CRITICAL indicators (log tampering, LSASS access, encoded cradle, Defender critical threat)
    if event_id in (1102, 104) and ("security" in chan_low or "system" in chan_low):
        return (
            "critical",
            SEVERITY_LABELS["critical"],
            95,
            0.95,
            f"Audit/event log cleared (EventID {event_id})",
        )

    if "sysmon" in chan_low:
        if event_id == 10 and "lsass.exe" in target_image:
            return (
                "critical",
                SEVERITY_LABELS["critical"],
                94,
                0.92,
                "Sysmon ProcessAccess targeting lsass.exe",
            )
        if event_id == 8:
            return (
                "critical",
                SEVERITY_LABELS["critical"],
                90,
                0.88,
                "Sysmon CreateRemoteThread cross-process injection",
            )
        if event_id == 25:
            return (
                "critical",
                SEVERITY_LABELS["critical"],
                93,
                0.90,
                "Sysmon ProcessTampering detected",
            )

    if _contains_any(combined, CRITICAL_CMD_MARKERS):
        return (
            "critical",
            SEVERITY_LABELS["critical"],
            92,
            0.90,
            "High-risk command-line cradle/obfuscation or shadow-copy tampering indicator",
        )

    if "defender" in chan_low and event_id in (1116, 1117, 1119):
        sev_id = str(fields.get("severityId") or fields.get("severityName") or "").lower()
        if any(tok in combined or tok in sev_id for tok in ("severe", "critical", "5")):
            return ("critical", SEVERITY_LABELS["critical"], 95, 0.94, f"Windows Defender critical threat event {event_id}")
        return ("high", SEVERITY_LABELS["high"], 80, 0.90, f"Windows Defender malware detection/action event {event_id}")

    # 2. HIGH indicators (persistence, new service/task/account, privileged group add, suspicious parent/child LOLBin)
    if event_id in (4698, 4720, 4724, 4728, 4732, 4756, 7045, 4697):
        return (
            "high",
            SEVERITY_LABELS["high"],
            78,
            0.86,
            f"Privileged account/group/service/task persistence EventID {event_id}",
        )

    if event_id == 4740:
        return ("high", SEVERITY_LABELS["high"], 76, 0.88, "Account lockout detected (EventID 4740)")

    if event_id in (4103, 4104) and _contains_any(combined, ("bypass", "invoke-", "frombase64", "net.webclient", "amsi", "hidden")):
        return (
            "high",
            SEVERITY_LABELS["high"],
            82,
            0.84,
            f"Suspicious PowerShell script block/module activity (EventID {event_id})",
        )

    if "sysmon" in chan_low and event_id in (12, 13, 14) and _contains_any(target_object, ("\\currentversion\\run", "\\services\\", "\\winlogon\\")):
        return (
            "high",
            SEVERITY_LABELS["high"],
            78,
            0.85,
            "Sysmon autorun/service registry persistence modification",
        )

    if "sysmon" in chan_low and event_id in (1, 3, 11) and _contains_any(image, SUSPICIOUS_PROC_MARKERS):
        if any(office in parent_image for office in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")):
            return (
                "high",
                SEVERITY_LABELS["high"],
                85,
                0.89,
                "Office application spawned LOLBin/script interpreter",
            )
        return (
            "medium",
            SEVERITY_LABELS["medium"],
            55,
            0.75,
            f"Sysmon Event {event_id} involving administrative/script binary",
        )

    # 3. MEDIUM indicators (explicit creds, admin privilege logon, firewall/WMI persistence, defender warnings, PowerShell blocks)
    if event_id == 4648:
        return ("medium", SEVERITY_LABELS["medium"], 52, 0.78, "Explicit credential logon (EventID 4648)")

    if event_id in (4946, 4947, 4948, 2004, 2005, 2006) or "firewall" in chan_low:
        if win_level in (1, 2) or event_id in (4946, 4947, 4948, 2004, 2005, 2006):
            return ("medium", SEVERITY_LABELS["medium"], 48, 0.74, f"Windows Firewall policy/rule change (EventID {event_id})")

    if "wmi-activity" in chan_low and event_id in (5858, 5861):
        return ("medium", SEVERITY_LABELS["medium"], 58, 0.76, f"WMI operational/consumer activity (EventID {event_id})")

    if event_id in (4104,) and "powershell" in chan_low:
        return ("medium", SEVERITY_LABELS["medium"], 45, 0.72, "PowerShell ScriptBlock execution logged (4104)")

    if event_id in (5140, 5145):
        return ("medium", SEVERITY_LABELS["medium"], 42, 0.70, f"Network share access check (EventID {event_id})")

    if event_id in (4688, 1) and _contains_any(image + " " + cmd, ("powershell", "cmd.exe", "certutil", "mshta", "bitsadmin", "rundll32", "regsvr32")):
        return ("medium", SEVERITY_LABELS["medium"], 50, 0.72, "Administrative shell or LOLBin process execution")

    if event_id in (4768, 4769, 4771, 4776) and status_hex not in ("", "0x0", "0"):
        return ("low", SEVERITY_LABELS["low"], 32, 0.80, f"Authentication ticket/validation failure ({event_id}, status={status_hex})")

    # 4. LOW indicators (single failed logons, non-SYSTEM special privileges, Win32 warnings & benign errors)
    if event_id == 4625:
        return ("low", SEVERITY_LABELS["low"], 28, 0.85, "Single failed Windows logon attempt (4625)")

    if event_id == 4672:
        if user in BENIGN_PRIV_ACCOUNTS or not user:
            return ("info", SEVERITY_LABELS["info"], 5, 0.90, "Standard built-in service account privilege logon")
        return ("low", SEVERITY_LABELS["low"], 25, 0.75, f"Special privileges assigned to interactive logon ({user})")

    if event_id in (1149, 1024) and ("terminalservices" in chan_low or "remotedesktop" in chan_low):
        return ("low", SEVERITY_LABELS["low"], 30, 0.78, f"RDP session authentication/connection event ({event_id})")

    if event_id in (400, 600) and "powershell" in chan_low:
        return ("low", SEVERITY_LABELS["low"], 18, 0.72, f"PowerShell engine/provider lifecycle ({event_id})")

    if "sysmon" in chan_low and event_id in (3, 11, 22):
        return ("low", SEVERITY_LABELS["low"], 22, 0.68, f"Sysmon telemetry event {event_id}")

    if win_level == 1:
        return ("critical", SEVERITY_LABELS["critical"], 90, 0.80, f"Win32 Critical level event in {channel}")
    if win_level == 2:
        if any(k in chan_low for k in ("security", "defender", "sysmon", "powershell")):
            return ("high", SEVERITY_LABELS["high"], 72, 0.75, f"Win32 Error level in security channel {channel}")
        return ("medium", SEVERITY_LABELS["medium"], 45, 0.70, f"Win32 Error level event in {channel}")
    if win_level == 3:
        return ("low", SEVERITY_LABELS["low"], 20, 0.75, f"Win32 Warning level event in {channel}")

    # 5. INFORMATIONAL baseline (4624 normal logon, 4634 logoff, 7036 service state, routine System/App events)
    if event_id == 4624:
        logon_type = str(fields.get("logonType") or "")
        if logon_type == "10":
            return ("low", SEVERITY_LABELS["low"], 26, 0.80, "Remote Interactive (RDP LogonType 10) authentication success")
        return ("info", SEVERITY_LABELS["info"], 8, 0.92, "Routine Windows logon success (4624)")

    if service_name and event_id == 7036:
        return ("info", SEVERITY_LABELS["info"], 4, 0.95, f"Routine Windows service state change ({service_name})")

    return ("info", SEVERITY_LABELS["info"], 5, 0.90, f"Informational event in {channel} (EventID {event_id})")
