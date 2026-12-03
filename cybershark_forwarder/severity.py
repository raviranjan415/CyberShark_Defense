from typing import Any, Dict

RAW_OS_LEVEL_LABELS: Dict[str, str] = {
    "info": "INFORMATIONAL",
    "warning": "WARNING",
    "error": "ERROR",
    "critical": "CRITICAL",
}

SEVERITY_LABELS: Dict[str, str] = {
    "info": "INFORMATIONAL",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}


def raw_os_level_to_severity(value: Any = None, win_level: int = 4) -> str:
    """
    Map endpoint OS event severity strictly to raw OS levels:
    ('info', 'warning', 'error', 'critical').
    Business threat severity and risk scoring happen centrally in backend DetectionEngine.
    """
    if value is not None:
        raw = str(value).strip().lower()
        if raw in ("critical", "crit", "1", "emerg", "emergency", "alert"):
            return "critical"
        if raw in ("error", "err", "2", "high"):
            return "error"
        if raw in ("warning", "warn", "3", "medium", "low"):
            return "warning"
        if raw in ("info", "informational", "information", "verbose", "debug", "notice", "0", "4", "5"):
            return "info"

    try:
        lvl = int(win_level)
    except (TypeError, ValueError):
        lvl = 4
    if lvl == 1:
        return "critical"
    if lvl == 2:
        return "error"
    if lvl == 3:
        return "warning"
    return "info"


normalize_raw_os_level = raw_os_level_to_severity


def normalize_severity_level(value: Any, default: str = "info") -> str:
    """Normalize arbitrary severity strings/levels into the central 5-tier scale."""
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
