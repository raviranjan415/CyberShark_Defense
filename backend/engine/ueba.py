"""
CyberShark Defense — deterministic UEBA & Risk-Based Alerting (RBA) helpers.

No machine-learning claims: every anomaly is a transparent, explainable rule so an analyst can
reproduce it from the evidence. Designed to keep false positives low:

* A user seen on two INTERNAL addresses (moving between workstations) is NOT an anomaly.
* A user authenticating from an INTERNAL and an EXTERNAL address (or two EXTERNAL addresses)
  inside the analysis window IS flagged (T1078 Valid Accounts).
* A user authenticating from >= LATERAL_MIN_INTERNAL_IPS distinct internal addresses is flagged
  as possible lateral movement / credential reuse (T1021).
"""
from __future__ import annotations

import datetime
from collections import defaultdict
from typing import Any, Dict, Iterable, List

from backend.engine.detection_engine import _AUTH_OK_TYPE_RE, is_internal_ip

LATERAL_MIN_INTERNAL_IPS = 4
_SEVERITY_WEIGHT = {"critical": 40.0, "high": 25.0, "medium": 10.0, "low": 3.0, "info": 1.0}
UEBA_ANOMALY_RISK = 20.0


def risk_level(score: float) -> str:
    """Canonical 0-100 risk score -> severity label (same bands used across the platform)."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _is_auth_success(ev: Dict[str, Any]) -> bool:
    et = str(ev.get("eventType") or ev.get("event_type") or "").lower()
    raw = str(ev.get("rawLog") or ev.get("raw_event") or "").lower()
    if str(ev.get("eventId") or "").isdigit() and int(ev["eventId"]) == 4624:
        return True
    if str(ev.get("category") or "").lower() == "authentication" and str(ev.get("outcome") or "").lower() == "success":
        return True
    if "accepted password" in raw or "accepted publickey" in raw:
        return True
    return bool(_AUTH_OK_TYPE_RE.search(et))


def analyze_user_behaviour(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_user: Dict[str, Dict[str, set]] = defaultdict(lambda: {"ips": set(), "events": set()})
    for ev in events:
        if not _is_auth_success(ev):
            continue
        user = str(ev.get("user") or "").strip()
        ip = str(ev.get("sourceIp") or ev.get("src_ip") or ev.get("source_ip") or "").strip()
        if not user or user.lower() in ("unknown", "none", "system") or not ip or ip.lower() in ("unknown", "none"):
            continue
        by_user[user.lower()]["ips"].add(ip)
        by_user[user.lower()]["events"].add(str(ev.get("id") or ev.get("event_id") or ""))

    anomalies: List[Dict[str, Any]] = []
    for user, data in by_user.items():
        ips = sorted(data["ips"])
        external = [i for i in ips if not is_internal_ip(i)]
        internal = [i for i in ips if is_internal_ip(i)]
        kind = None
        if len(ips) >= 2 and external and (internal or len(external) >= 2):
            kind, tech, desc = (
                "MULTI_SOURCE_LOGIN", "T1078",
                f"User '{user}' authenticated from {len(ips)} sources including external address(es) {external}.",
            )
        elif len(internal) >= LATERAL_MIN_INTERNAL_IPS:
            kind, tech, desc = (
                "POSSIBLE_LATERAL_MOVEMENT", "T1021",
                f"User '{user}' authenticated from {len(internal)} distinct internal hosts.",
            )
        if kind:
            anomalies.append({
                "user": user, "type": kind, "techniqueId": tech, "sourceIps": ips,
                "evidenceIds": sorted(e for e in data["events"] if e), "description": desc,
                "severity": "high" if external else "medium",
            })
    return anomalies


def compute_entity_risk(alerts: Iterable[Any], anomalies: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Risk = sum(severity weight x confidence) per entity, capped at 100. Closed alerts never count."""
    ent: Dict[tuple, Dict[str, Any]] = {}

    def slot(kind: str, name: str) -> Dict[str, Any]:
        return ent.setdefault((kind, name), {"entity": name, "type": kind, "riskScore": 0.0, "alertCount": 0, "techniques": set()})

    for a in alerts:
        if str(getattr(a, "status", "OPEN")).upper() in ("CLOSED", "RESOLVED", "FALSE_POSITIVE"):
            continue
        host = getattr(a, "asset_hostname", None)
        if not host or str(host).lower() in ("unknown", "none"):
            continue
        weight = _SEVERITY_WEIGHT.get(str(getattr(a, "severity", "low")).lower(), 3.0)
        conf = max(0.0, min(100.0, float(getattr(a, "confidence_score", None) or 80.0))) / 100.0
        s = slot("host", str(host))
        s["riskScore"] += weight * conf
        s["alertCount"] += 1
        if getattr(a, "technique_id", None):
            s["techniques"].add(a.technique_id)
    for an in anomalies:
        s = slot("user", an["user"])
        s["riskScore"] += UEBA_ANOMALY_RISK
        s["alertCount"] += 1
        s["techniques"].add(an["techniqueId"])

    out = []
    for s in ent.values():
        score = round(min(100.0, s["riskScore"]), 1)
        out.append({**s, "riskScore": score, "riskLevel": risk_level(score), "techniques": sorted(s["techniques"])})
    return sorted(out, key=lambda x: x["riskScore"], reverse=True)


def utc_window_start(hours: int) -> float:
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)).timestamp()
