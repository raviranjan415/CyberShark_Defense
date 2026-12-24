from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, require_permission
from backend.database.models import AlertModel, TriageReviewModel, UserModel, AutomatedTriageAdviceModel
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.triage import build_queue, explain

router = APIRouter(
    prefix="/ai/triage",
    tags=["Analyst triage"],
    dependencies=[
        Depends(require_permission("VIEW_ALERTS")),
        Depends(require_permission("BASIC_AI_QUERY")),
    ],
)


class Disposition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "UNCERTAIN"]
    reason: str = Field(min_length=4, max_length=300)
    evaluationCategory: Optional[
        Literal[
            "TRUE_POSITIVE",
            "FALSE_POSITIVE",
            "TRUE_NEGATIVE",
            "FALSE_NEGATIVE",
            "INSUFFICIENT_EVIDENCE",
            "REQUIRES_HUMAN_REVIEW",
        ]
    ] = None
    groundTruthLabel: Optional[Literal["MALICIOUS", "BENIGN", "UNCERTAIN"]] = None
    analystTimeSeconds: Optional[float] = Field(default=None, ge=0.0)
    aiTimeSeconds: Optional[float] = Field(default=None, ge=0.0)


def find_alert(db, tenant, alert_id):
    alert = db.query(AlertModel).filter_by(org_id=tenant, id=alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@router.get("")
def queue(
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(250, ge=1, le=500),
    tenant: str = Depends(get_current_tenant_id),
    db: Session = Depends(get_db),
):
    return build_queue(db, tenant, hours, limit)


@router.post("/{alert_id}/explain")
def analyze(
    alert_id: str,
    actor: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant: str = Depends(get_current_tenant_id),
    db: Session = Depends(get_db),
):
    result = explain(find_alert(db, tenant, alert_id), tenant)
    log_audit_event(
        db,
        actor.id,
        actor.role,
        "AI_TRIAGE_ADVICE",
        "ALERT",
        alert_id,
        org_id=tenant,
        metadata={
            k: result[k] for k in ("label", "mode", "provider", "models", "promptVersion", "citations")
        },
    )
    return result


@router.get("/{alert_id}/automatic-advice")
def automatic_advice(alert_id: str, db: Session = Depends(get_db),
    actor: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant: str = Depends(get_current_tenant_id)):
    find_alert(db, tenant, alert_id)
    row = db.query(AutomatedTriageAdviceModel).filter_by(alert_id=alert_id, org_id=tenant).first()
    if not row:
        return {"available": False}
    import json
    return {"available": True, "createdAt": row.created_at.isoformat().replace("+00:00","") + "Z",
            "advice": json.loads(row.result_json)}


@router.put("/{alert_id}/review")
def review(
    alert_id: str,
    req: Disposition,
    actor: UserModel = Depends(require_permission("REVIEW_ALERTS")),
    tenant: str = Depends(get_current_tenant_id),
    db: Session = Depends(get_db),
):
    find_alert(db, tenant, alert_id)
    row = db.get(TriageReviewModel, (tenant, alert_id))
    old = row.decision if row else None
    if not row:
        row = TriageReviewModel(org_id=tenant, alert_id=alert_id)
        db.add(row)
    row.decision, row.reason, row.analyst_id = req.decision, req.reason, actor.id
    row.evaluation_category = req.evaluationCategory or (
        "REQUIRES_HUMAN_REVIEW" if req.decision == "UNCERTAIN" else req.decision
    )
    if req.groundTruthLabel is not None:
        row.ground_truth_label = req.groundTruthLabel
    if req.analystTimeSeconds is not None:
        row.analyst_time_seconds = req.analystTimeSeconds
    if req.aiTimeSeconds is not None:
        row.ai_time_seconds = req.aiTimeSeconds
    log_audit_event(
        db,
        actor.id,
        actor.role,
        "ALERT_REVIEW",
        "ALERT",
        alert_id,
        org_id=tenant,
        metadata={"previous": old, **req.model_dump()},
    )
    return {"id": alert_id, **req.model_dump()}


# Explicit exact-match policies. No regex or broad wildcards, no dropping or closing alerts.
import datetime as dt
import uuid
from backend.database.models import AlertRoutingPolicyModel
from backend.engine.alert_routing import evidence_summary, matches


class RoutingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    host: str = Field(min_length=1, max_length=128)
    severity: Literal["low", "info"]
    reason: str = Field(min_length=8, max_length=300)
    days: int = Field(ge=1, le=30)


def routing_policy(req, tenant, actor_id):
    now = dt.datetime.now(dt.timezone.utc)
    return AlertRoutingPolicyModel(id="ROUTE-" + uuid.uuid4().hex, org_id=tenant,
        source=req.source, title=req.title, host=req.host, severity=req.severity,
        reason=req.reason, created_by=actor_id, expires_at=now + dt.timedelta(days=req.days), enabled=True)


@router.get("/filters")
def get_filters(db: Session = Depends(get_db), tenant: str = Depends(get_current_tenant_id)):
    rows = db.query(AlertRoutingPolicyModel).filter_by(org_id=tenant).order_by(
        AlertRoutingPolicyModel.created_at.desc()).limit(500).all()
    return [x.to_dict() for x in rows]


@router.post("/filters/preview")
def preview_filter(req: RoutingRequest, db: Session = Depends(get_db),
    actor: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant: str = Depends(get_current_tenant_id)):
    p = routing_policy(req, tenant, actor.id)
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)
    candidates = db.query(AlertModel).filter_by(org_id=tenant, source=p.source, title=p.title,
        asset_hostname=p.host, severity=p.severity, status="OPEN").filter(
        AlertModel.timestamp >= since).limit(501).all()
    decisions = {r.alert_id: r.decision for r in db.query(TriageReviewModel).filter(
        TriageReviewModel.org_id == tenant,
        TriageReviewModel.alert_id.in_([a.id for a in candidates])).all()}
    selected = [a.id for a in candidates[:500] if matches(p, a, evidence_summary(a, tenant))
                and decisions.get(a.id) in (None, "FALSE_POSITIVE")]
    return {"matched": len(selected), "sampleIds": selected[:10], "scanned": min(len(candidates), 500),
            "truncated": len(candidates) > 500, "windowDays": 7}


@router.post("/filters")
def create_filter(req: RoutingRequest, db: Session = Depends(get_db),
    actor: UserModel = Depends(require_permission("MANAGE_RULES")),
    approver: UserModel = Depends(require_permission("APPROVE_RULES")),
    tenant: str = Depends(get_current_tenant_id)):
    if db.query(AlertRoutingPolicyModel).filter_by(org_id=tenant, enabled=True).filter(
        AlertRoutingPolicyModel.expires_at > dt.datetime.now(dt.timezone.utc)).count() >= 500:
        raise HTTPException(409, "Maximum active policies reached. Disable unused policies.")
    p = routing_policy(req, tenant, actor.id)
    db.add(p)
    log_audit_event(db, actor.id, actor.role, "ALERT_ROUTING_POLICY_CREATED", "ROUTING_POLICY",
                    p.id, org_id=tenant, metadata=req.model_dump())
    return p.to_dict()


class DisableRoutingRequest(BaseModel):
    reason: str = Field(min_length=4, max_length=300)


@router.post("/filters/{policy_id}/disable")
def disable_filter(policy_id: str, req: DisableRoutingRequest, db: Session = Depends(get_db),
    actor: UserModel = Depends(require_permission("MANAGE_RULES")),
    approver: UserModel = Depends(require_permission("APPROVE_RULES")),
    tenant: str = Depends(get_current_tenant_id)):
    row = db.query(AlertRoutingPolicyModel).filter_by(org_id=tenant, id=policy_id).first()
    if not row:
        raise HTTPException(404, "Policy not found")
    row.enabled = False
    log_audit_event(db, actor.id, actor.role, "ALERT_ROUTING_POLICY_DISABLED", "ROUTING_POLICY",
                    row.id, org_id=tenant, metadata={"reason": req.reason})
    return row.to_dict()
