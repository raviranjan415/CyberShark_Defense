"""Deterministic, read-only pre-investigation and scoped low-risk queue routing."""
import datetime as dt
import json
from backend.database.models import AlertRoutingPolicyModel
from backend.engine.event_store import event_store


def evidence_summary(alert, tenant):
    try:
        ids = json.loads(alert.evidence_ids or "[]")
    except (ValueError, TypeError):
        ids = []
    ids = list(dict.fromkeys(i for i in ids if isinstance(i, str))) if isinstance(ids, list) else []
    verified = []
    for event_id in ids[:20]:
        ev = event_store.get_event_by_id(event_id)
        if ev and (ev.get("orgId") or ev.get("org_id")) == tenant:
            verified.append(ev)
    risky = any(e.get("watchlist_hits") or str(e.get("asset_criticality", "")).lower() == "critical"
                or str(e.get("severity", "")).lower() in {"high", "critical"} for e in verified)
    complete = bool(ids) and len(verified) == len(ids)
    return {"verified": len(verified), "linked": len(ids), "complete": complete,
            "elevatedEvidence": risky}


def matches(policy, alert, evidence):
    return (alert.severity.lower() in {"info", "low"}
            and alert.severity.lower() == policy.severity
            and alert.source == policy.source
            and alert.title == policy.title
            and alert.asset_hostname == policy.host
            and alert.status == "OPEN"
            and evidence["complete"] and not evidence["elevatedEvidence"])


def active_policies(db, tenant):
    return db.query(AlertRoutingPolicyModel).filter_by(org_id=tenant, enabled=True).filter(
        AlertRoutingPolicyModel.expires_at > dt.datetime.now(dt.timezone.utc)
    ).order_by(AlertRoutingPolicyModel.created_at.desc()).limit(500).all()
