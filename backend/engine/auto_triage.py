"""Opt-in, budgeted automatic advisory review. No automatic containment or closure."""
import asyncio
import datetime as dt
import json
import logging
import os
from sqlalchemy import case, or_
from backend.database.models import AlertModel, AutomatedTriageAdviceModel, TriageReviewModel
from backend.database.session import SessionLocal
from backend.engine.triage import explain
from backend.engine.audit_logger import log_audit_event

logger = logging.getLogger(__name__)


def run_one(tenant):
    """At most one open alert in a configured tenant per invocation."""
    if not tenant or os.getenv("TRIAGE_PROVIDER","off") == "off":
        return None
    now = dt.datetime.now(dt.timezone.utc)
    with SessionLocal() as db:
        alert = (db.query(AlertModel)
            .outerjoin(AutomatedTriageAdviceModel, (AutomatedTriageAdviceModel.alert_id == AlertModel.id)
                       & (AutomatedTriageAdviceModel.org_id == tenant))
            .outerjoin(TriageReviewModel, (TriageReviewModel.alert_id == AlertModel.id)
                       & (TriageReviewModel.org_id == tenant))
            .filter(~AlertModel.id.startswith("GAP-"), AlertModel.org_id == tenant, AlertModel.status.in_(["OPEN","INVESTIGATING"]),
                AlertModel.timestamp >= now - dt.timedelta(hours=24), AlertModel.timestamp <= now,
                or_(AutomatedTriageAdviceModel.alert_id.is_(None),
                    AutomatedTriageAdviceModel.created_at < now - dt.timedelta(hours=6)),
                or_(TriageReviewModel.alert_id.is_(None), TriageReviewModel.decision == "UNCERTAIN"))
            .order_by(case((AlertModel.severity == "critical",0),(AlertModel.severity=="high",1),else_=2),
                      AlertModel.timestamp.asc(),AlertModel.id).first())
        if not alert:
            return None
        # Release relational read transaction before provider I/O.
        db.expunge(alert)
        db.rollback()
    result = explain(alert, tenant)
    with SessionLocal() as db:
        live = db.query(AlertModel).filter_by(id=alert.id,org_id=tenant).first()
        if not live or live.status not in ("OPEN","INVESTIGATING") or live.evidence_ids != alert.evidence_ids:
            return None
        row = db.get(AutomatedTriageAdviceModel, alert.id)
        if not row:
            row = AutomatedTriageAdviceModel(alert_id=alert.id,org_id=tenant)
            db.add(row)
        if row.org_id != tenant:
            return None
        row.result_json = json.dumps(result)
        row.created_at = dt.datetime.now(dt.timezone.utc)
        log_audit_event(db, "CYBERSHARK_AUTOMATED_TRIAGE", "SYSTEM",
            "AUTOMATED_TRIAGE_ADVICE", "ALERT", alert.id, org_id=tenant,
            metadata={k:result[k] for k in ("label","mode","provider","models","citations","promptVersion")})
        return alert.id


async def auto_review_loop():
    # Only explicitly named tenants are eligible. Global budget: one alert each cycle.
    tenants = list(dict.fromkeys(t.strip() for t in os.getenv("TRIAGE_AUTO_ORGS","").split(",") if t.strip()))
    if os.getenv("TRIAGE_AUTO_ENABLED","false").lower() != "true" or not tenants:
        return
    try:
        interval = max(30,min(3600,int(os.getenv("TRIAGE_AUTO_INTERVAL_SECONDS","60"))))
    except ValueError:
        interval = 60
    index = 0
    while True:
        try:
            await asyncio.to_thread(run_one, tenants[index % len(tenants)])
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Automatic advisory review failed")
        index += 1
        await asyncio.sleep(interval)
