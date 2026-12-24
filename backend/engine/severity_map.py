"""
CyberShark Defense — canonical severity model and cross-platform mappings.

ONE internal scale (info < low < medium < high < critical) with documented, unit-tested mappings to:
Splunk ES (severity + urgency), Microsoft Sentinel, Wazuh rule levels (0-15), RFC 5424 syslog,
CVSS v4.0 qualitative bands and CERT-In handling. Nothing else in the code base should invent its own table.

NOTE: Splunk urgency matrix and the CERT-In helpers are *advisory models*: validate them against your own
Splunk ES version / legal counsel before relying on them for compliance decisions.
"""
from __future__ import annotations

import datetime
from typing import Any, Dict, Optional

CANONICAL = ("info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(CANONICAL)}

_ALIASES = {
    "informational": "info", "information": "info", "notice": "info", "debug": "info", "none": "info",
    "warning": "medium", "warn": "medium", "moderate": "medium",
    "error": "high", "err": "high", "severe": "high",
    "crit": "critical", "fatal": "critical", "emergency": "critical", "emerg": "critical", "alert": "critical",
}


def normalize(value: Any, default: str = "info") -> str:
    v = str(value or "").strip().lower()
    if v in RANK:
        return v
    return _ALIASES.get(v, default)


def max_severity(*values: Any) -> str:
    return max((normalize(v) for v in values), key=lambda s: RANK[s], default="info")


# ----------------------------------------------------------------------------------------------- Splunk ES
_SPLUNK_LABEL = {"info": "informational", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
_PRIORITIES = ("unknown", "informational", "low", "medium", "high", "critical")
_URGENCY = {  # severity -> urgency per asset priority (columns follow _PRIORITIES); modelled on the ES default matrix
    "critical": ("high", "medium", "high", "high", "critical", "critical"),
    "high":     ("high", "low", "medium", "high", "high", "critical"),
    "medium":   ("medium", "low", "low", "medium", "high", "high"),
    "low":      ("low", "informational", "low", "low", "medium", "medium"),
    "info":     ("informational", "informational", "informational", "low", "low", "low"),
}


def to_splunk_severity(sev: Any) -> str:
    return _SPLUNK_LABEL[normalize(sev)]


def splunk_urgency(sev: Any, asset_priority: Any = "unknown") -> str:
    pri = str(asset_priority or "unknown").strip().lower()
    pri = "informational" if pri == "info" else pri
    idx = _PRIORITIES.index(pri) if pri in _PRIORITIES else 0
    return _URGENCY[normalize(sev)][idx]


# ----------------------------------------------------------------------------------------------- Sentinel
_SENTINEL = {"info": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "High"}


def to_sentinel_severity(sev: Any) -> str:
    """Sentinel analytics rules have no 'Critical' tier: critical collapses to High (keep canonical in tags)."""
    return _SENTINEL[normalize(sev)]


# ----------------------------------------------------------------------------------------------- Wazuh levels
# Identical bands to the CSQL engine (backend/engine/csql_engine._level_to_severity); a unit test pins them together.
_WAZUH_REPRESENTATIVE = {"info": 3, "low": 3, "medium": 6, "high": 10, "critical": 13}


def to_wazuh_level(sev: Any) -> int:
    return _WAZUH_REPRESENTATIVE[normalize(sev)]


def wazuh_level_to_canonical(level: Any) -> Optional[str]:
    try:
        lvl = int(float(level))
    except (TypeError, ValueError):
        return None
    if lvl >= 12:
        return "critical"
    if lvl >= 8:
        return "high"
    if lvl >= 4:
        return "medium"
    return "low"


# ----------------------------------------------------------------------------------------------- syslog / CVSS
_SYSLOG = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}


def to_syslog_severity(sev: Any) -> int:
    return _SYSLOG[normalize(sev)]


def cvss_to_canonical(score: Any) -> str:
    """CVSS v3.x/v4.0 qualitative rating bands."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "info"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low" if s > 0 else "info"


def all_mappings(sev: Any, asset_priority: Any = "unknown") -> Dict[str, Any]:
    s = normalize(sev)
    return {
        "canonical": s,
        "splunk": {"severity": to_splunk_severity(s), "urgency": splunk_urgency(s, asset_priority)},
        "sentinel": to_sentinel_severity(s),
        "wazuhLevel": to_wazuh_level(s),
        "syslog": to_syslog_severity(s),
    }


# ----------------------------------------------------------------------------------------------- CERT-In (India)
CERTIN_REPORTING_HOURS = 6  # CERT-In Directions of 28 Apr 2022: report within 6 hours of noticing an Annexure I incident


def certin_report_deadline(noticed_at: datetime.datetime) -> datetime.datetime:
    if noticed_at.tzinfo is None:
        noticed_at = noticed_at.replace(tzinfo=datetime.timezone.utc)
    return noticed_at + datetime.timedelta(hours=CERTIN_REPORTING_HOURS)
