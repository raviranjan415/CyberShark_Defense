"""
CyberShark Defense — Central Normalizer (OCSF / Splunk CIM / Sentinel ASIM Unified Schema)
Parses multi-source security telemetry, handles malformed records cleanly into the Dead-Letter Queue,
and enriches events against persistent Watchlists and Asset Inventory.
"""

import csv
import datetime
import hashlib
import io
import json
import logging
import re
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("cybershark.normalizer")

# Standardized OCSF / CIM / ASIM field list
CANONICAL_FIELDS = (
    "event_id",
    "timestamp",
    "ingested_at",
    "org_id",
    "source_type",
    "category",
    "action",
    "outcome",
    "severity_raw",
    "host",
    "host_ip",
    "user",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "process_name",
    "process_cmd",
    "file_path",
    "hash_sha256",
    "message",
    "raw_event",
    "parsed_ok",
)

GROK_PATTERNS: Dict[str, str] = {
    "IP": r"(?:\d{1,3}\.){3}\d{1,3}",
    "IPV4": r"(?:\d{1,3}\.){3}\d{1,3}",
    "INT": r"-?\d+",
    "NUMBER": r"-?\d+(?:\.\d+)?",
    "WORD": r"\b\w+\b",
    "NOTSPACE": r"\S+",
    "SPACE": r"\s*",
    "DATA": r".*?",
    "GREEDYDATA": r".*",
    "TIMESTAMP_ISO8601": r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
    "SYSLOGTIMESTAMP": r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}",
    "USERNAME": r"[a-zA-Z0-9_.@-]+",
}

WIN_EVENT_CATALOG: Dict[int, Tuple[str, str, str]] = {
    4624: ("authentication", "logon", "success"),
    4625: ("authentication", "logon", "failure"),
    4648: ("authentication", "explicit_logon", "success"),
    4672: ("iam", "special_privileges_assigned", "success"),
    4688: ("process", "process_create", "success"),
    4697: ("persistence", "service_install", "success"),
    4698: ("persistence", "scheduled_task_create", "success"),
    4720: ("iam", "user_create", "success"),
    7045: ("persistence", "service_install", "success"),
    1102: ("defense_evasion", "audit_log_clear", "success"),
    104: ("defense_evasion", "event_log_clear", "success"),
}

SYSMON_EVENT_CATALOG: Dict[int, Tuple[str, str, str]] = {
    1: ("process", "process_create", "success"),
    3: ("network", "network_connect", "success"),
    7: ("process", "image_load", "success"),
    8: ("process", "create_remote_thread", "success"),
    10: ("process", "process_access", "success"),
    11: ("file", "file_create", "success"),
    22: ("dns", "dns_query", "success"),
    25: ("process", "process_tampering", "success"),
}

SYSLOG_PRI_RAW_MAP = {
    0: "critical",
    1: "critical",
    2: "critical",
    3: "error",
    4: "warning",
    5: "info",
    6: "info",
    7: "info",
}

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def normalize_raw_severity(value: Any, default: str = "info") -> str:
    if value is None:
        return default
    raw = str(value).strip().lower()
    if raw in ("critical", "crit", "emerg", "emergency", "alert", "1", "fatal"):
        return "critical"
    if raw in ("error", "err", "2", "high"):
        return "error"
    if raw in ("warning", "warn", "3", "medium", "low"):
        return "warning"
    if raw in ("info", "informational", "information", "notice", "debug", "verbose", "0", "4", "5", "6", "7"):
        return "info"
    return default


def _to_iso_utc(ts_val: Any = None) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    if ts_val is None or str(ts_val).strip() in ("", "-"):
        return now.isoformat().replace("+00:00", "Z")
    s = str(ts_val).strip()
    try:
        # Epoch seconds or millis
        if re.fullmatch(r"\d+(?:\.\d+)?", s):
            num = float(s)
            if num > 1e12:
                num /= 1000.0
            dt = datetime.datetime.fromtimestamp(num, tz=datetime.timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        pass

    # Nginx / Apache time: 01/Dec/2026:12:34:56 +0000
    m_web = re.match(r"(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2})(?:\s*([+-]\d{4}))?", s)
    if m_web:
        try:
            day, mon_s, yr, hms, tz = m_web.groups()
            dt = datetime.datetime.strptime(f"{day}/{mon_s}/{yr}:{hms}", "%d/%b/%Y:%H:%M:%S")
            dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except Exception:
            pass

    # Syslog RFC 3164 time: Nov 29 10:15:00
    m_sys = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", s)
    if m_sys:
        mon_s, day_s, hh, mm, ss = m_sys.groups()
        mon = MONTH_MAP.get(mon_s, now.month)
        try:
            dt = datetime.datetime(now.year, mon, int(day_s), int(hh), int(mm), int(ss), tzinfo=datetime.timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except Exception:
            pass

    return now.isoformat().replace("+00:00", "Z")


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return None


def compile_grok_to_regex(grok_pattern: str) -> str:
    """Translate standard %{SYNTAX:semantic} Grok placeholders into Python named regex groups."""
    def _repl(match: re.Match) -> str:
        syntax = match.group(1)
        semantic = match.group(2)
        inner = GROK_PATTERNS.get(syntax.upper(), r"\S+")
        if semantic:
            return f"(?P<{semantic}>{inner})"
        return f"({inner})"

    return re.sub(r"%\{([A-Za-z0-9_]+)(?::([A-Za-z0-9_]+))?\}", _repl, grok_pattern)


def test_custom_parser(parser_type: str, pattern: str, sample_logs: List[str]) -> Dict[str, Any]:
    """Run live Regex / Grok / JSON parser extraction against sample log lines."""
    p_type = (parser_type or "REGEX").upper().strip()
    compiled_regex = pattern
    regex_obj = None

    if p_type == "GROK":
        compiled_regex = compile_grok_to_regex(pattern)
        regex_obj = re.compile(compiled_regex)
    elif p_type == "REGEX":
        regex_obj = re.compile(pattern)

    parsed_rows = []
    matched_count = 0
    for idx, line in enumerate(sample_logs):
        raw = line.strip()
        if not raw:
            continue
        if p_type == "JSON":
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    matched_count += 1
                    parsed_rows.append({"lineNumber": idx + 1, "matched": True, "fields": obj, "raw": raw})
                else:
                    parsed_rows.append({"lineNumber": idx + 1, "matched": False, "error": "JSON value is not an object", "raw": raw})
            except Exception as exc:
                parsed_rows.append({"lineNumber": idx + 1, "matched": False, "error": str(exc), "raw": raw})
        else:
            m = regex_obj.search(raw) if regex_obj else None
            if m:
                matched_count += 1
                fields = m.groupdict() or {f"group_{i + 1}": g for i, g in enumerate(m.groups())}
                parsed_rows.append({"lineNumber": idx + 1, "matched": True, "fields": fields, "raw": raw})
            else:
                parsed_rows.append({"lineNumber": idx + 1, "matched": False, "error": "Pattern did not match", "raw": raw})

    return {
        "parserType": p_type,
        "compiledRegex": compiled_regex if p_type in ("REGEX", "GROK") else None,
        "totalLines": len(parsed_rows),
        "matchedLines": matched_count,
        "rows": parsed_rows,
    }


def parse_cef_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse ArcSight CEF: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension."""
    idx = line.find("CEF:")
    if idx < 0:
        return None
    cef_part = line[idx + 4 :]
    parts = re.split(r"(?<!\\)\|", cef_part, maxsplit=7)
    if len(parts) < 7:
        return {"_parse_error": "Malformed CEF header (expected at least 7 pipe-delimited fields)", "raw_event": line}
    version, vendor, product, dev_ver, sig_id, name, sev = parts[:7]
    ext_str = parts[7] if len(parts) == 8 else ""
    ext: Dict[str, str] = {}
    if ext_str:
        # Parse key=val pairs preserving spaces in values
        matches = list(re.finditer(r"(\w+)=", ext_str))
        for i, m in enumerate(matches):
            k = m.group(1)
            v_start = m.end()
            v_end = matches[i + 1].start() if i + 1 < len(matches) else len(ext_str)
            ext[k] = ext_str[v_start:v_end].strip()

    prefix_ts = None
    if idx > 0:
        prefix = line[:idx].strip()
        if prefix:
            prefix_ts = prefix.split()[0]

    return {
        "source_type": f"CEF/{vendor}/{product}".strip("/"),
        "source": product or vendor or "CEF",
        "category": ext.get("cat") or "network",
        "action": ext.get("act") or name or sig_id,
        "outcome": ext.get("outcome") or "unknown",
        "severity_raw": normalize_raw_severity(sev),
        "host": ext.get("dhost") or ext.get("dvchost") or ext.get("shost") or "cef-device",
        "host_ip": ext.get("dvc"),
        "user": ext.get("duser") or ext.get("suser"),
        "src_ip": ext.get("src"),
        "src_port": _safe_int(ext.get("spt")),
        "dst_ip": ext.get("dst"),
        "dst_port": _safe_int(ext.get("dpt")),
        "process_name": ext.get("sproc") or ext.get("dproc"),
        "file_path": ext.get("fname") or ext.get("filePath"),
        "hash_sha256": ext.get("fileHash"),
        "eventType": name or f"CEF-{sig_id}",
        "timestamp": _to_iso_utc(ext.get("rt") or ext.get("end") or prefix_ts),
        "message": ext.get("msg") or name,
        "raw_event": line,
        "parsed_ok": True,
        "cefVersion": version,
        "signatureId": sig_id,
    }


def parse_leef_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse IBM QRadar LEEF: LEEF:Version|Vendor|Product|Version|EventID|Attributes."""
    idx = line.find("LEEF:")
    if idx < 0:
        return None
    leef_part = line[idx + 5 :]
    parts = leef_part.split("|", 5)
    if len(parts) < 5:
        return {"_parse_error": "Malformed LEEF header (expected at least 5 pipe-delimited fields)", "raw_event": line}
    version, vendor, product, dev_ver, ev_id = parts[:5]
    attrs_raw = parts[5] if len(parts) == 6 else ""
    sep = "\t" if "\t" in attrs_raw else r"\s+"
    attrs: Dict[str, str] = {}
    for tok in re.split(sep, attrs_raw.strip()):
        if "=" in tok:
            k, v = tok.split("=", 1)
            attrs[k.strip()] = v.strip()

    return {
        "source_type": f"LEEF/{vendor}/{product}".strip("/"),
        "source": product or vendor or "LEEF",
        "category": attrs.get("cat") or "security",
        "action": attrs.get("action") or ev_id,
        "outcome": attrs.get("outcome") or "unknown",
        "severity_raw": normalize_raw_severity(attrs.get("sev")),
        "host": attrs.get("identHostName") or attrs.get("devName") or "leef-device",
        "host_ip": attrs.get("devTimeFormat") if False else attrs.get("identSrc"),
        "user": attrs.get("usrName") or attrs.get("srcPreNAT"),
        "src_ip": attrs.get("src"),
        "src_port": _safe_int(attrs.get("srcPort")),
        "dst_ip": attrs.get("dst"),
        "dst_port": _safe_int(attrs.get("dstPort")),
        "eventType": f"LEEF-{ev_id}",
        "timestamp": _to_iso_utc(attrs.get("devTime")),
        "message": attrs.get("msg") or f"LEEF {ev_id}",
        "raw_event": line,
        "parsed_ok": True,
    }


def parse_syslog_message(line: str, fallback_ip: Optional[str] = None) -> Dict[str, Any]:
    """Parse RFC 5424, RFC 3164, CEF, LEEF, Nginx/Apache, Firewall/DNS, Linux auth, or Windows event text."""
    raw = line.strip()
    if not raw:
        return {"_parse_error": "Empty log line", "raw_event": raw}

    if "CEF:" in raw:
        cef = parse_cef_line(raw)
        if cef:
            if not cef.get("src_ip") and fallback_ip:
                cef["src_ip"] = fallback_ip
            return cef

    if "LEEF:" in raw:
        leef = parse_leef_line(raw)
        if leef:
            if not leef.get("src_ip") and fallback_ip:
                leef["src_ip"] = fallback_ip
            return leef

    # JSON line embedded
    if raw.startswith("{") and raw.endswith("}"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                obj.setdefault("raw_event", raw)
                return obj
        except Exception as exc:
            return {"_parse_error": f"Invalid JSON syntax: {exc}", "raw_event": raw}

    pri = 14
    rest = raw
    pri_match = re.match(r"^<(\d{1,3})>(.*)$", raw)
    if pri_match:
        pri = int(pri_match.group(1))
        rest = pri_match.group(2).strip()
    sev_raw = SYSLOG_PRI_RAW_MAP.get(pri % 8, "info")

    # RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
    rfc5424 = re.match(r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", rest)
    if rfc5424:
        ts, host, app, _proc, msgid, msg = (
            rfc5424.group(2), rfc5424.group(3), rfc5424.group(4),
            rfc5424.group(5), rfc5424.group(6), rfc5424.group(7),
        )
        base = {
            "timestamp": _to_iso_utc(ts),
            "host": host if host != "-" else "syslog-host",
            "source": app if app != "-" else "Syslog",
            "source_type": "LINUX_SYSLOG",
            "severity_raw": sev_raw,
            "src_ip": fallback_ip,
            "message": msg,
            "raw_event": raw,
            "process_name": app if app != "-" else None,
        }
        return _enrich_from_text(base, msg)

    # RFC 3164: Mon DD HH:MM:SS HOST TAG[pid]: MSG
    rfc3164 = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[\s]+)(?:\[\d+\])?:\s*(.*)$", rest)
    if rfc3164:
        ts_str, host, tag, msg = rfc3164.group(1), rfc3164.group(2), rfc3164.group(3), rfc3164.group(4)
        base = {
            "timestamp": _to_iso_utc(ts_str),
            "host": host,
            "source": f"Linux/{tag}",
            "source_type": "LINUX_AUTH" if tag in ("sshd", "sudo", "su", "pam") else "LINUX_SYSLOG",
            "severity_raw": sev_raw,
            "src_ip": fallback_ip,
            "process_name": tag,
            "message": msg,
            "raw_event": raw,
        }
        return _enrich_from_text(base, msg)

    # Plain unstructured or key=value line -> attempt domain extraction (Apache/Nginx/Firewall/Linux/Windows)
    base = {
        "timestamp": _to_iso_utc(None),
        "host": "unknown",
        "source": "LogIngest",
        "severity_raw": sev_raw,
        "src_ip": fallback_ip,
        "message": raw,
        "raw_event": raw,
    }
    enriched = _enrich_from_text(base, raw)
    # Detect completely corrupted binary/garbage lines with zero alphanumeric structure
    if not re.search(r"[A-Za-z0-9]{3,}", raw) or "\x00" in raw:
        return {"_parse_error": "Unparseable binary or non-text log line", "raw_event": raw}
    return enriched


def _enrich_from_text(doc: Dict[str, Any], text: str) -> Dict[str, Any]:
    """Extract OCSF/CIM fields from Windows, Linux auth/sudo, Nginx/Apache, Firewall, and DNS messages."""
    low = text.lower()

    # 1. Nginx / Apache Combined Access Log
    m_web = re.match(
        r'^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)[^"]*"\s+(\d{3})\s+(\d+|-)',
        text.strip(),
    )
    if m_web:
        ip, auth_user, ts_s, method, uri, status_code, bytes_s = m_web.groups()
        code = int(status_code)
        doc.update({
            "source_type": "WEB_ACCESS",
            "source": doc.get("source") if doc.get("source") != "LogIngest" else "Nginx/Apache",
            "category": "web",
            "action": method.lower(),
            "outcome": "success" if code < 400 else "failure",
            "src_ip": ip,
            "user": auth_user if auth_user != "-" else doc.get("user"),
            "timestamp": _to_iso_utc(ts_s),
            "url": uri,
            "http_status": code,
            "bytes": int(bytes_s) if bytes_s.isdigit() else 0,
            "eventType": f"HTTP {method} {code}",
            "severity_raw": "error" if code >= 500 else ("warning" if code >= 400 else "info"),
            "parsed_ok": True,
        })
        return doc

    # 2. SSH failed / accepted login
    m_ssh_fail = re.search(
        r"failed\s+(?:password|publickey|keyboard-interactive)\s+for\s+(?:invalid\s+user\s+)?([a-zA-Z0-9_.@-]+)\s+from\s+((?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(\d+))?",
        text,
        re.IGNORECASE,
    )
    if m_ssh_fail:
        doc.update({
            "source_type": "LINUX_AUTH",
            "category": "authentication",
            "action": "ssh_login",
            "outcome": "failure",
            "user": m_ssh_fail.group(1),
            "src_ip": m_ssh_fail.group(2),
            "src_port": _safe_int(m_ssh_fail.group(3)),
            "dst_port": 22,
            "process_name": "sshd",
            "eventType": "Failed Login (SSH)",
            "severity_raw": "warning",
            "parsed_ok": True,
        })
        return doc

    m_ssh_ok = re.search(
        r"accepted\s+(?:password|publickey|keyboard-interactive)\s+for\s+([a-zA-Z0-9_.@-]+)\s+from\s+((?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(\d+))?",
        text,
        re.IGNORECASE,
    )
    if m_ssh_ok:
        doc.update({
            "source_type": "LINUX_AUTH",
            "category": "authentication",
            "action": "ssh_login",
            "outcome": "success",
            "user": m_ssh_ok.group(1),
            "src_ip": m_ssh_ok.group(2),
            "src_port": _safe_int(m_ssh_ok.group(3)),
            "dst_port": 22,
            "process_name": "sshd",
            "eventType": "Successful Login (SSH)",
            "severity_raw": "info",
            "parsed_ok": True,
        })
        return doc

    # 3. Linux sudo
    m_sudo = re.search(r"sudo.*?:\s*([a-zA-Z0-9_.@-]+)\s*:.*?USER=([^\s;]+).*?COMMAND=(.+)$", text, re.IGNORECASE)
    if m_sudo:
        doc.update({
            "source_type": "LINUX_AUTH",
            "category": "iam",
            "action": "sudo_exec",
            "outcome": "failure" if "authentication failure" in low or "not in sudoers" in low else "success",
            "user": m_sudo.group(1),
            "target_user": m_sudo.group(2),
            "process_name": "sudo",
            "process_cmd": m_sudo.group(3).strip(),
            "eventType": "Sudo Privilege Elevation",
            "severity_raw": "warning",
            "parsed_ok": True,
        })
        return doc

    # 4. Windows Security / Sysmon textual markers (4624/4625/4648/4672/4688/4697/4698/4720/7045 + Sysmon 1,3,7,11,22)
    m_win_id = re.search(r"(?:EventID|Event\s*Code|win_event_id)[=:\s]+(\d+)", text, re.IGNORECASE)
    if m_win_id:
        wid = int(m_win_id.group(1))
        is_sysmon = "sysmon" in low
        cat, act, out = (
            SYSMON_EVENT_CATALOG.get(wid, ("endpoint", f"sysmon_{wid}", "success"))
            if is_sysmon
            else WIN_EVENT_CATALOG.get(wid, ("windows", f"event_{wid}", "failure" if wid == 4625 else "success"))
        )
        doc["eventId"] = wid
        doc["category"] = cat
        doc["action"] = act
        doc["outcome"] = out
        doc["source_type"] = "WINDOWS_SYSMON" if is_sysmon else "WINDOWS_EVENT"
        if wid == 4625:
            doc["eventType"] = "Failed Windows Logon (4625)"
            doc["severity_raw"] = "warning"
        elif wid == 4624:
            doc["eventType"] = "Successful Windows Logon (4624)"
        elif wid == 4688 or (is_sysmon and wid == 1):
            doc["eventType"] = f"Process Creation ({wid})"

    # 5. Firewall / DNS key-value extractions
    kv_ip_src = re.search(r"(?:src_ip|srcip|source_ip|IpAddress|SRC)=([0-9\.]+)", text, re.IGNORECASE)
    kv_ip_dst = re.search(r"(?:dst_ip|dstip|destination_ip|DestinationIp|DST)=([0-9\.]+)", text, re.IGNORECASE)
    kv_spt = re.search(r"(?:src_port|spt|SourcePort)=([0-9]+)", text, re.IGNORECASE)
    kv_dpt = re.search(r"(?:dst_port|dpt|DestinationPort)=([0-9]+)", text, re.IGNORECASE)
    kv_user = re.search(r"(?:TargetUserName|user|usr|account)=([^\s,;]+)", text, re.IGNORECASE)
    kv_host = re.search(r"(?:Computer|host|hostname)=([^\s,;]+)", text, re.IGNORECASE)
    kv_proc = re.search(r"(?:NewProcessName|Image|process|proc)=([^\s,;]+)", text, re.IGNORECASE)
    kv_cmd = re.search(r"(?:CommandLine|cmd)=(\"[^\"]+\"|[^\r\n]+)", text, re.IGNORECASE)

    if kv_ip_src:
        doc["src_ip"] = kv_ip_src.group(1)
    if kv_ip_dst:
        doc["dst_ip"] = kv_ip_dst.group(1)
        doc.setdefault("category", "network")
    if kv_spt:
        doc["src_port"] = _safe_int(kv_spt.group(1))
    if kv_dpt:
        doc["dst_port"] = _safe_int(kv_dpt.group(1))
    if kv_user:
        doc["user"] = kv_user.group(1)
    if kv_host and doc.get("host") in (None, "", "unknown"):
        doc["host"] = kv_host.group(1)
    if kv_proc:
        doc["process_name"] = kv_proc.group(1)
    if kv_cmd:
        doc["process_cmd"] = kv_cmd.group(1).strip('"')
    if "action=drop" in low or "action=deny" in low or "blocked" in low:
        doc["action"] = "block"
        doc["outcome"] = "failure"
    elif "dns" in low or "query=" in low:
        doc.setdefault("category", "dns")
        doc.setdefault("action", "dns_query")

    doc["parsed_ok"] = True
    return doc


def parse_xml_event(xml_text: str) -> List[Dict[str, Any]]:
    """Parse Windows Event XML (<Event> or <Events><Event>...) or generic XML records."""
    rows: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        return [{"_parse_error": f"Invalid XML: {exc}", "raw_event": xml_text[:500]}]

    tag_clean = root.tag.split("}")[-1]
    event_nodes = [root] if tag_clean == "Event" else [el for el in root.iter() if el.tag.split("}")[-1] == "Event"]
    if not event_nodes:
        # Generic XML element extraction
        flat: Dict[str, Any] = {"raw_event": xml_text[:1000]}
        for child in root.iter():
            name = child.tag.split("}")[-1]
            if child.text and child.text.strip():
                flat[name] = child.text.strip()
        return [flat]

    for ev_el in event_nodes:
        rec: Dict[str, Any] = {"raw_event": ET.tostring(ev_el, encoding="unicode")[:2000]}
        sys_el = next((c for c in ev_el if c.tag.split("}")[-1] == "System"), None)
        if sys_el is not None:
            for c in sys_el:
                t = c.tag.split("}")[-1]
                if t == "EventID" and c.text:
                    rec["eventId"] = _safe_int(c.text)
                elif t == "Level" and c.text:
                    lvl_int = _safe_int(c.text) or 4
                    rec["severity_raw"] = {1: "critical", 2: "error", 3: "warning"}.get(lvl_int, "info")
                elif t == "Computer" and c.text:
                    rec["host"] = c.text
                elif t == "Channel" and c.text:
                    rec["channel"] = c.text
                    rec["source"] = f"Windows/{c.text}"
                elif t == "TimeCreated":
                    rec["timestamp"] = _to_iso_utc(c.attrib.get("SystemTime"))
        ev_data = next((c for c in ev_el if c.tag.split("}")[-1] == "EventData"), None)
        if ev_data is not None:
            for d in ev_data:
                nm = d.attrib.get("Name")
                if nm and d.text:
                    rec[nm] = d.text
        rows.append(rec)
    return rows


def parse_evtx_bytes(raw_bytes: bytes, max_records: int = 5000) -> List[Dict[str, Any]]:
    """Parse binary Windows .evtx bytes via python-evtx (fallback to XML extraction)."""
    try:
        import tempfile
        import os
        from Evtx.Evtx import Evtx

        with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tf:
            tf.write(raw_bytes)
            tmp_path = tf.name
        try:
            records: List[Dict[str, Any]] = []
            with Evtx(tmp_path) as log:
                for i, record in enumerate(log.records()):
                    if i >= max_records:
                        break
                    xml_str = record.xml()
                    records.extend(parse_xml_event(xml_str))
            return records
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    except Exception as exc:
        # Try UTF-8 XML fallback if text-wrapped EVTX
        try:
            text = raw_bytes.decode("utf-8", errors="ignore")
            if "<Event" in text:
                return parse_xml_event(text)
        except Exception:
            pass
        return [{"_parse_error": f"EVTX binary parse failure: {exc}", "raw_event": repr(raw_bytes[:128])}]


def extract_upload_records(
    filename: str,
    raw_bytes: bytes,
    file_format: Optional[str] = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Parse uploaded `.log`, `.txt`, `.json`, `.jsonl`, `.csv`, `.xml`, `.cef`, `.leef`, `.evtx` files
    into raw event dictionaries (preserving malformed records with `_parse_error` for DLQ).
    """
    ext = (file_format or (filename.rsplit(".", 1)[-1] if "." in filename else "log")).lower().lstrip(".")
    if ext == "evtx":
        return "evtx", parse_evtx_bytes(raw_bytes)

    text = raw_bytes.decode("utf-8", errors="replace")
    if ext == "json":
        stripped = text.strip()
        if not stripped:
            return "json", [{"_parse_error": "Empty JSON payload", "raw_event": ""}]
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return "json", [p if isinstance(p, dict) else {"_parse_error": "Non-object JSON array element", "raw_event": str(p)} for p in parsed]
            if isinstance(parsed, dict):
                if isinstance(parsed.get("Records"), list):
                    return "json", parsed["Records"]
                if isinstance(parsed.get("events"), list):
                    return "json", parsed["events"]
                return "json", [parsed]
        except Exception:
            # Try JSONL if multi-line JSON file
            ext = "jsonl"

    if ext in ("jsonl", "ndjson"):
        rows = []
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    obj.setdefault("raw_event", s)
                    rows.append(obj)
                else:
                    rows.append({"_parse_error": "JSONL line is not an object", "raw_event": s})
            except Exception as exc:
                rows.append({"_parse_error": f"Invalid JSONL syntax: {exc}", "raw_event": s})
        return "jsonl", rows

    if ext == "csv":
        rows = []
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            clean_row = {str(k).strip(): v for k, v in row.items() if k is not None}
            clean_row.setdefault("raw_event", json.dumps(clean_row))
            rows.append(clean_row)
        return "csv", rows

    if ext == "xml":
        return "xml", parse_xml_event(text)

    if ext == "cef":
        rows = [parse_cef_line(line) or {"_parse_error": "Not a valid CEF record", "raw_event": line} for line in text.splitlines() if line.strip()]
        return "cef", rows

    if ext == "leef":
        rows = [parse_leef_line(line) or {"_parse_error": "Not a valid LEEF record", "raw_event": line} for line in text.splitlines() if line.strip()]
        return "leef", rows

    # `.log`, `.txt`, syslog mixed
    rows = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        rows.append(parse_syslog_message(s))
    return ext or "log", rows


def load_active_watchlists_and_assets(db: Any, org_id: str) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Fetch active non-expired watchlist entries and asset criticality map for org_id."""
    if db is None:
        return [], {}
    from backend.database.models import WatchlistModel, WatchlistEntryModel, AssetModel

    now = datetime.datetime.now(datetime.timezone.utc)
    wl_rows = db.query(WatchlistModel).filter(WatchlistModel.org_id == org_id).all()
    wl_map = {w.id: w for w in wl_rows}
    entries = db.query(WatchlistEntryModel).filter(WatchlistEntryModel.org_id == org_id).all()

    active_watchlists: List[Dict[str, Any]] = []
    for ent in entries:
        exp = ent.expires_at
        if exp:
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=datetime.timezone.utc)
            if exp <= now:
                continue
        parent = wl_map.get(ent.watchlist_id)
        active_watchlists.append({
            "watchlistId": ent.watchlist_id,
            "watchlistName": parent.name if parent else "Watchlist",
            "category": parent.category if parent else "malicious_ips",
            "value": (ent.value or "").strip().lower(),
            "rawValue": ent.value,
            "severity": ent.severity or "high",
            "label": ent.label or "",
        })

    asset_map: Dict[str, str] = {}
    for asset in db.query(AssetModel).filter(AssetModel.org_id == org_id).all():
        tags = (asset.tags or "").lower()
        loc = (asset.location or "").lower()
        crit = "low"
        if "critical" in tags or "domain controller" in tags or "dc" in loc or (asset.risk_score or 0) >= 80:
            crit = "critical"
        elif "production" in tags or "dmz" in loc or asset.type == "SERVER" or (asset.risk_score or 0) >= 50:
            crit = "high"
        elif (asset.risk_score or 0) >= 25:
            crit = "medium"
        if asset.hostname:
            asset_map[asset.hostname.lower()] = crit
        if asset.ip:
            asset_map[asset.ip.lower()] = crit

    return active_watchlists, asset_map


def compute_dedup_hash(doc: Dict[str, Any]) -> str:
    payload = "|".join([
        str(doc.get("org_id") or ""),
        str(doc.get("host") or ""),
        str(doc.get("source_type") or ""),
        str(doc.get("timestamp") or ""),
        str(doc.get("raw_event") or doc.get("message") or ""),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def normalize_event(
    raw_ev: Any,
    *,
    org_id: str,
    default_source: str = "IngestAPI",
    default_source_type: str = "AUTHORIZED_API",
    default_hostname: str = "unknown",
    default_os_type: str = "unknown",
    default_agent_id: Optional[str] = None,
    device_id: Optional[str] = None,
    ingest_channel: Optional[str] = None,
    upload_batch_id: Optional[str] = None,
    active_watchlists: Optional[List[Dict[str, Any]]] = None,
    asset_criticality_map: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Normalize any raw dict or log line into the unified OCSF/CIM/ASIM schema.
    Invalid or unparseable events are returned with parsed_ok=False and parse_error
    so callers route them into the Dead-Letter Queue rather than dropping silently.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    if not isinstance(raw_ev, dict):
        return {
            "event_id": f"DLQ-{uuid.uuid4().hex[:10].upper()}",
            "id": f"DLQ-{uuid.uuid4().hex[:10].upper()}",
            "timestamp": now_iso,
            "@timestamp": now_iso,
            "ingested_at": now_iso,
            "org_id": org_id,
            "orgId": org_id,
            "source_type": default_source_type,
            "raw_event": str(raw_ev),
            "parsed_ok": False,
            "parse_error": f"Expected JSON object or parsed record, got {type(raw_ev).__name__}",
        }

    if raw_ev.get("_parse_error"):
        ev_id = str(raw_ev.get("event_id") or raw_ev.get("id") or f"DLQ-{uuid.uuid4().hex[:10].upper()}")
        return {
            "event_id": ev_id,
            "id": ev_id,
            "timestamp": now_iso,
            "@timestamp": now_iso,
            "ingested_at": now_iso,
            "org_id": org_id,
            "orgId": org_id,
            "source_type": raw_ev.get("source_type") or default_source_type,
            "upload_batch_id": upload_batch_id,
            "raw_event": str(raw_ev.get("raw_event") or json.dumps(raw_ev)),
            "parsed_ok": False,
            "parse_error": str(raw_ev.get("_parse_error")),
        }

    semantic_keys = (
        "message", "msg", "rawLog", "raw_message", "eventType", "event_type",
        "eventId", "EventID", "action", "src_ip", "sourceIp", "dst_ip", "destinationIp",
        "host", "hostname", "Computer", "user", "process_name", "command", "CommandLine",
        "url", "domain", "hash_sha256",
    )
    has_semantic = any(raw_ev.get(k) not in (None, "", []) for k in semantic_keys)
    raw_msg = str(
        raw_ev.get("raw_event")
        or raw_ev.get("raw_message")
        or raw_ev.get("rawLog")
        or raw_ev.get("message")
        or ""
    ).strip()

    if not has_semantic and (not raw_msg or raw_msg.startswith("{")):
        ev_id = str(raw_ev.get("event_id") or raw_ev.get("id") or f"DLQ-{uuid.uuid4().hex[:10].upper()}")
        return {
            "event_id": ev_id,
            "id": ev_id,
            "timestamp": now_iso,
            "@timestamp": now_iso,
            "ingested_at": now_iso,
            "org_id": org_id,
            "orgId": org_id,
            "source_type": default_source_type,
            "upload_batch_id": upload_batch_id,
            "raw_event": raw_msg or json.dumps(raw_ev),
            "parsed_ok": False,
            "parse_error": "Unstructured record missing semantic event or message fields",
        }

    # Run text enrichment when message contains Windows/Linux/Nginx/CEF indicators
    working = dict(raw_ev)
    if raw_msg and (not working.get("action") or not working.get("src_ip")):
        working = _enrich_from_text(working, raw_msg)

    # Reject completely empty events with no structured identity fields
    if not raw_msg and not working.get("eventType") and not working.get("event_type") and not working.get("eventId"):
        ev_id = str(working.get("event_id") or working.get("id") or f"DLQ-{uuid.uuid4().hex[:10].upper()}")
        return {
            "event_id": ev_id,
            "id": ev_id,
            "timestamp": now_iso,
            "@timestamp": now_iso,
            "ingested_at": now_iso,
            "org_id": org_id,
            "orgId": org_id,
            "source_type": default_source_type,
            "upload_batch_id": upload_batch_id,
            "raw_event": json.dumps(raw_ev),
            "parsed_ok": False,
            "parse_error": "Missing message/rawLog/eventType payload",
        }

    ev_id = str(working.get("event_id") or working.get("id") or f"EVT-{uuid.uuid4().hex[:10].upper()}")
    ts_iso = _to_iso_utc(working.get("@timestamp") or working.get("timestamp") or working.get("eventTime") or working.get("time"))
    host = str(working.get("host") or working.get("hostname") or working.get("Computer") or default_hostname or "unknown")
    host_ip = working.get("host_ip") or working.get("hostIp")
    src_ip = working.get("src_ip") or working.get("source_ip") or working.get("sourceIp") or working.get("IpAddress") or working.get("sourceIPAddress")
    dst_ip = working.get("dst_ip") or working.get("destination_ip") or working.get("destinationIp") or working.get("DestinationIp")
    src_port = _safe_int(working.get("src_port") or working.get("sourcePort"))
    dst_port = _safe_int(working.get("dst_port") or working.get("destinationPort"))
    user = working.get("user") or working.get("TargetUserName") or working.get("username") or working.get("SubjectUserName")
    proc_name = working.get("process_name") or working.get("processName") or working.get("image") or working.get("NewProcessName")
    proc_cmd = working.get("process_cmd") or working.get("commandLine") or working.get("CommandLine") or working.get("scriptBlockText")
    syscheck = working.get("syscheck") if isinstance(working.get("syscheck"), dict) else {}
    file_path = working.get("file_path") or working.get("file") or working.get("targetFilename") or working.get("TargetFilename") or syscheck.get("path")
    hash_sha256 = working.get("hash_sha256") or working.get("hashSha256") or working.get("sha256") or syscheck.get("sha256_after") or syscheck.get("sha256")
    if not hash_sha256 and isinstance(working.get("hashes"), str):
        m_hash = re.search(r"SHA256=([A-Fa-f0-9]{64})", working["hashes"])
        if m_hash:
            hash_sha256 = m_hash.group(1).lower()

    source = str(working.get("source") or ("CyberShark FIM" if syscheck else default_source))
    source_type = str(working.get("source_type") or working.get("sourceType") or ("FIM" if syscheck else default_source_type))
    win_eid = _safe_int(working.get("eventId") or working.get("EventID"))

    category = str(working.get("category") or working.get("eventCategory") or ("file" if syscheck else "")).strip().lower()
    action = str(working.get("action") or syscheck.get("event") or "").strip().lower()
    outcome = str(working.get("outcome") or "").strip().lower()
    ev_type = str(working.get("eventType") or working.get("event_type") or "")

    # Windows & Sysmon canonical mapping
    if win_eid is not None:
        is_sysmon = "sysmon" in source.lower() or "sysmon" in source_type.lower()
        cat_m, act_m, out_m = (
            SYSMON_EVENT_CATALOG.get(win_eid, (category or "endpoint", action or f"sysmon_{win_eid}", outcome or "success"))
            if is_sysmon
            else WIN_EVENT_CATALOG.get(win_eid, (category or "windows", action or f"win_event_{win_eid}", outcome or "success"))
        )
        category = category or cat_m
        action = action or act_m
        outcome = outcome or out_m
        if not ev_type:
            ev_type = f"{'Sysmon' if is_sysmon else 'Windows'} {win_eid}"

    if not category:
        if file_path:
            category = "file"
        elif src_ip or dst_ip or dst_port:
            category = "network"
        elif proc_name or proc_cmd:
            category = "process"
        elif user:
            category = "authentication"
        else:
            category = "security"

    if not action:
        action = ev_type.lower().replace(" ", "_") if ev_type else "logged"
    if not outcome:
        outcome = "failure" if any(k in raw_msg.lower() or k in ev_type.lower() for k in ("fail", "denied", "blocked", "error")) else "success"
    if not ev_type:
        ev_type = f"{category}:{action}"

    sev_raw = normalize_raw_severity(working.get("severity_raw") or working.get("severity") or working.get("level"), default="info")
    # Preserve raw severity or central backend 5-tier scale alias without escalating benign logs on ingest
    sev_norm = "high" if sev_raw == "error" else ("low" if sev_raw == "warning" else sev_raw)
    msg = str(working.get("message") or raw_msg or ev_type)
    raw_ev_str = raw_msg or json.dumps(working)
    agent_id = working.get("agent_id") or working.get("forwarderId") or default_agent_id

    # Enrich Watchlist Hits
    watchlist_hits: List[str] = []
    if active_watchlists:
        domain_candidates = re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", msg.lower())
        cand_values = {
            v.lower()
            for v in (src_ip, dst_ip, host, user, host_ip, working.get("domain"), working.get("queryName"))
            if v
        }
        cand_values.update(domain_candidates)
        for wl in active_watchlists:
            wval = wl.get("value")
            if wval and wval in cand_values:
                hit_label = f"{wl.get('category')}:{wl.get('watchlistName')}:{wl.get('rawValue')}"
                if hit_label not in watchlist_hits:
                    watchlist_hits.append(hit_label)

    # Asset criticality enrichment
    asset_crit = "medium"
    if asset_criticality_map:
        asset_crit = (
            asset_criticality_map.get(host.lower())
            or (asset_criticality_map.get(str(host_ip).lower()) if host_ip else None)
            or (asset_criticality_map.get(str(dst_ip).lower()) if dst_ip else None)
            or "unknown"
        )

    doc = dict(working)
    doc.update({
        # Canonical OCSF / CIM / ASIM fields
        "event_id": ev_id,
        "timestamp": ts_iso,
        "ingested_at": now_iso,
        "org_id": org_id,
        "source_type": source_type,
        "category": category,
        "action": action,
        "outcome": outcome,
        "severity_raw": sev_raw,
        "host": host,
        "host_ip": host_ip,
        "user": user,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "process_name": proc_name,
        "process_cmd": proc_cmd,
        "file_path": file_path,
        "file": file_path,
        "hash_sha256": hash_sha256,
        "message": msg,
        "raw_event": raw_ev_str,
        "parsed_ok": True,
        "parse_error": None,
        "watchlist_hits": watchlist_hits,
        "asset_criticality": asset_crit,
        # Backwards-compatible ECS & CyberShark UI aliases
        "id": ev_id,
        "@timestamp": ts_iso,
        "ingestion_timestamp": now_iso,
        "ingestionTimestamp": now_iso,
        "orgId": org_id,
        "sourceType": source_type,
        "source": source,
        "event_type": ev_type,
        "eventType": ev_type,
        "hostname": host,
        "os_type": str(working.get("os_type") or working.get("osName") or default_os_type or "unknown"),
        "agent_id": agent_id,
        "forwarderId": agent_id,
        "forwarder_id": agent_id,
        "source_ip": src_ip,
        "sourceIp": src_ip,
        "destination_ip": dst_ip,
        "destinationIp": dst_ip,
        "destinationPort": dst_port,
        "processName": proc_name,
        "commandLine": proc_cmd,
        "hashSha256": hash_sha256,
        "severity": sev_norm,
        "raw_message": raw_ev_str,
        "rawLog": raw_ev_str,
    })
    if device_id:
        doc["deviceId"] = device_id
    if ingest_channel:
        doc["ingestChannel"] = ingest_channel
    if upload_batch_id:
        doc["upload_batch_id"] = upload_batch_id
    doc["dedup_hash"] = compute_dedup_hash(doc)
    return doc
