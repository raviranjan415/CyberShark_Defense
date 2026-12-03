"""
CyberShark Defense AI — Incident Response & Lifecycle Router
Supports full workflow (`NEW -> TRIAGING -> IN_PROGRESS -> CONTAINED -> RESOLVED -> CLOSED`),
mandatory closure classification (`True Positive`, `Benign Positive`, `False Positive`),
analyst assignment, worknotes, linked raw OpenSearch/EventStore logs, escalations, and SLA tracking.
"""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, require_permission, require_role, verify_tenant_access
from backend.config import settings
from backend.database.models import AlertModel, IncidentModel, UserModel
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.escalation_engine import escalation_engine
from backend.engine.event_store import event_store
from backend.engine.incident_lifecycle import (
    CLOSURE_CLASSIFICATIONS,
    get_incident_risk_score,
    incident_lifecycle_engine,
)
from backend.infrastructure.opensearch import opensearch_service

router = APIRouter(prefix="/incidents", tags=["Incidents Management"])


def _serialize_incident(db: Session, inc: IncidentModel) -> Dict[str, Any]:
    out = inc.to_dict()
    out["riskScore"] = get_incident_risk_score(db, inc)
    return out


class CreateIncidentRequest(BaseModel):
    title: str
    severity: str = "HIGH"
    priority: str = "P2"
    businessImpact: str = "MEDIUM"
    summary: str
    affectedAssetIds: Optional[List[str]] = None
    attackerIps: Optional[List[str]] = None
    mitreTechniques: Optional[List[str]] = None
    evidenceIds: Optional[List[str]] = None


class StatusUpdateRequest(BaseModel):
    status: str
    closureClassification: Optional[str] = None
    notes: Optional[str] = ""


class AssignIncidentRequest(BaseModel):
    assignedAnalyst: str


class AddWorknoteRequest(BaseModel):
    note: str


class TransitionStageRequest(BaseModel):
    newStage: str
    notes: Optional[str] = ""
    closureChecklist: Optional[Dict[str, bool]] = None
    closureClassification: Optional[str] = None


class EscalateIncidentRequest(BaseModel):
    toRole: str
    reason: str
    triggerType: str = "MANUAL_ANALYST_DISCRETION"
    riskSummary: str
    recommendedNextActions: str
    toAnalystId: Optional[str] = None


class AddTaskRequest(BaseModel):
    title: str
    assignedTo: str
    dueInHours: int = 4


class LessonsLearnedRequest(BaseModel):
    lessonsLearned: str


class GroupAlertsRequest(BaseModel):
    alertIds: List[str]
    title: Optional[str] = None
    severity: Optional[str] = None


class CorrelateLiveRequest(BaseModel):
    windowMinutes: int = 60
    minRuleLevel: int = 7


@router.get("")
def get_incidents(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incidents = db.query(IncidentModel).filter(
        IncidentModel.org_id == tenant_id
    ).order_by(IncidentModel.created_at.desc()).all()
    return [_serialize_incident(db, i) for i in incidents]


@router.post("/correlate-live")
def correlate_live_incidents(
    req: Optional[CorrelateLiveRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Correlate high-severity engine alerts into grouped Incidents with dynamic risk scoring."""
    body = req or CorrelateLiveRequest()
    return incident_lifecycle_engine.correlate_live_alerts(
        db=db,
        org_id=tenant_id,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        window_minutes=body.windowMinutes,
        min_rule_level=body.minRuleLevel,
    )


@router.post("")
def create_incident(
    req: CreateIncidentRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    now = datetime.datetime.now(datetime.timezone.utc)
    inc_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
    actor = current_user.name if current_user else "System Detection"
    sev_up = (req.severity or "HIGH").upper()
    sla_mins = 15 if sev_up == "CRITICAL" else (30 if sev_up == "HIGH" else 120)

    incident = IncidentModel(
        id=inc_id,
        org_id=tenant_id,
        title=req.title,
        severity=sev_up,
        priority=req.priority,
        business_impact=req.businessImpact,
        status="NEW",
        lifecycle_phase="DETECTION",
        assigned_analyst=actor,
        affected_asset_ids=json.dumps(req.affectedAssetIds or []),
        attacker_ips=json.dumps(req.attackerIps or []),
        mitre_techniques=json.dumps(req.mitreTechniques or []),
        evidence_ids=json.dumps(req.evidenceIds or []),
        summary=req.summary,
        sla_minutes=sla_mins,
        sla_due_at=now + datetime.timedelta(minutes=sla_mins),
        created_at=now,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    log_audit_event(
        db,
        actor=actor,
        actor_role=current_user.role,
        action="INCIDENT_CREATED",
        entity_type="INCIDENT",
        entity_id=inc_id,
        org_id=tenant_id,
        metadata={"severity": sev_up, "title": req.title},
    )
    return incident.to_dict()


@router.get("/{incident_id}")
def get_incident_by_id(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)
    return _serialize_incident(db, incident)


@router.get("/{incident_id}/events")
def get_incident_linked_events(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Fetch exact raw/normalized security events linked to this incident."""
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)

    ev_ids = json.loads(incident.evidence_ids or "[]")
    events: List[Dict[str, Any]] = []
    if settings.OPENSEARCH_ENABLED and ev_ids:
        try:
            res = opensearch_service.execute_dsl_search({
                "size": min(100, len(ev_ids)),
                "query": {"bool": {"filter": [{"term": {"org_id": tenant_id}}, {"terms": {"event_id": ev_ids}}]}},
            })
            events = res["events"]
        except Exception:
            events = []
    if not events:
        for eid in ev_ids:
            ev = event_store.get_event_by_id(str(eid))
            if ev and (ev.get("orgId") or ev.get("org_id")) == tenant_id:
                events.append(ev)

    return {"incidentId": incident_id, "eventIds": ev_ids, "events": events}


@router.patch("/{incident_id}/status")
@router.post("/{incident_id}/transition")
def update_incident_status(
    incident_id: str,
    req: StatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)
    try:
        updated = incident_lifecycle_engine.transition_status(
            db,
            incident_id=incident_id,
            org_id=tenant_id,
            new_status=req.status,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            closure_classification=req.closureClassification,
            notes=req.notes or "",
        )
        return _serialize_incident(db, updated)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.patch("/{incident_id}/assign")
def assign_incident(
    incident_id: str,
    req: AssignIncidentRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("ASSIGN_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)

    now = datetime.datetime.now(datetime.timezone.utc)
    incident.assigned_analyst = req.assignedAnalyst.strip()
    if incident.status == "NEW":
        incident.status = "TRIAGING"
    timeline = json.loads(incident.timeline or "[]")
    timeline.append({"timestamp": now.isoformat(), "event": f"Assigned to {incident.assigned_analyst}", "actor": current_user.name})
    incident.timeline = json.dumps(timeline)
    incident.updated_at = now
    db.commit()
    db.refresh(incident)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INCIDENT_ASSIGNED",
        entity_type="INCIDENT",
        entity_id=incident_id,
        org_id=tenant_id,
        metadata={"assignedAnalyst": incident.assigned_analyst},
    )
    return _serialize_incident(db, incident)


@router.post("/{incident_id}/notes")
def add_incident_worknote(
    incident_id: str,
    req: AddWorknoteRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)

    now = datetime.datetime.now(datetime.timezone.utc)
    note_obj = {
        "id": f"NOTE-{uuid.uuid4().hex[:6].upper()}",
        "author": current_user.name or current_user.email,
        "authorRole": current_user.role,
        "note": req.note.strip(),
        "createdAt": now.isoformat(),
    }
    notes = json.loads(getattr(incident, "worknotes_json", "[]") or "[]")
    notes.append(note_obj)
    incident.worknotes_json = json.dumps(notes)
    incident.updated_at = now
    db.commit()
    db.refresh(incident)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INCIDENT_WORKNOTE_ADDED",
        entity_type="INCIDENT",
        entity_id=incident_id,
        org_id=tenant_id,
        metadata={"noteId": note_obj["id"]},
    )
    return note_obj


@router.post("/{incident_id}/transition-stage")
def transition_lifecycle_stage(
    incident_id: str,
    req: TransitionStageRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(
        IncidentModel.id == incident_id,
        IncidentModel.org_id == tenant_id,
    ).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    try:
        return incident_lifecycle_engine.transition_stage(
            db=db,
            incident_id=incident_id,
            new_stage=req.newStage,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            notes=req.notes or "",
            closure_checklist=req.closureChecklist,
            closure_classification=req.closureClassification,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/{incident_id}/escalate")
def escalate_incident(
    incident_id: str,
    req: EscalateIncidentRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_role(["L1_ANALYST", "L2_ANALYST", "L3_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"])),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id, IncidentModel.org_id == tenant_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    try:
        rec = escalation_engine.create_escalation_request(
            db=db,
            org_id=tenant_id,
            incident_id=incident_id,
            from_analyst_id=current_user.name or current_user.email,
            from_role=current_user.role,
            to_role=req.toRole,
            reason=req.reason,
            trigger_type=req.triggerType,
            risk_summary=req.riskSummary,
            recommended_next_actions=req.recommendedNextActions,
            to_analyst_id=req.toAnalystId,
        )
        return rec.to_dict()
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/escalations/{escalation_id}/acknowledge")
def acknowledge_escalation(
    escalation_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_role(["L1_ANALYST", "L2_ANALYST", "L3_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"])),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        return escalation_engine.acknowledge_escalation(
            db=db,
            escalation_id=escalation_id,
            org_id=tenant_id,
            receiving_analyst_id=current_user.name or current_user.email,
            receiving_role=current_user.role,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/{incident_id}/tasks")
def add_incident_task(
    incident_id: str,
    req: AddTaskRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)
    try:
        return incident_lifecycle_engine.add_incident_task(
            db=db,
            incident_id=incident_id,
            title=req.title,
            assigned_to=req.assignedTo,
            due_in_hours=req.dueInHours,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


@router.post("/{incident_id}/lessons-learned")
def record_lessons_learned(
    incident_id: str,
    req: LessonsLearnedRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    verify_tenant_access(incident.org_id, tenant_id)
    try:
        return incident_lifecycle_engine.record_lessons_learned(
            db=db,
            incident_id=incident_id,
            lessons_learned_text=req.lessonsLearned,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


@router.post("/group-alerts")
def group_alerts_into_incident(
    req: GroupAlertsRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    if not req.alertIds:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="alertIds cannot be empty")
    alerts = db.query(AlertModel).filter(AlertModel.id.in_(req.alertIds), AlertModel.org_id == tenant_id).all()
    if not alerts:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No matching alerts found in tenant scope")

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    top_sev = req.severity or max(alerts, key=lambda a: sev_rank.get((a.severity or "low").lower(), 0)).severity
    merged_ev = sorted({eid for a in alerts for eid in json.loads(a.evidence_ids or "[]")})
    merged_mitre = sorted({a.technique_id for a in alerts if a.technique_id})
    merged_hosts = sorted({a.asset_hostname for a in alerts if a.asset_hostname})

    inc_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
    inc = IncidentModel(
        id=inc_id,
        org_id=tenant_id,
        title=req.title or f"Grouped Incident ({len(alerts)} correlated alerts): {alerts[0].title}",
        severity=top_sev.upper(),
        priority="P1" if top_sev.lower() == "critical" else "P2",
        status="TRIAGING",
        lifecycle_phase="TRIAGE",
        assigned_analyst=current_user.name,
        affected_asset_names=json.dumps(merged_hosts),
        mitre_techniques=json.dumps(merged_mitre),
        evidence_ids=json.dumps(merged_ev),
        alert_ids=json.dumps([a.id for a in alerts]),
        summary=f"Correlated {len(alerts)} alerts across host(s) {', '.join(merged_hosts)}.",
    )
    for a in alerts:
        a.status = "IN_PROGRESS"
    db.add(inc)
    db.commit()
    db.refresh(inc)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INCIDENT_ALERTS_GROUPED",
        entity_type="INCIDENT",
        entity_id=inc_id,
        org_id=tenant_id,
        metadata={"alertIds": req.alertIds, "count": len(alerts)},
    )
    return _serialize_incident(db, inc)
