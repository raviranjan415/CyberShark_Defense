"""
CyberShark Defense AI — Incident Response Command Centre & Lifecycle Router
Provides incident creation, 8-phase lifecycle transitions, L1/L2/L3 escalations, tasks, and lessons learned.
"""

import datetime
import uuid
import json
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import IncidentModel, UserModel
from backend.api.deps import get_current_user, require_permission, require_role, get_current_tenant_id, verify_tenant_access
from backend.engine.incident_lifecycle import incident_lifecycle_engine
from backend.engine.escalation_engine import escalation_engine

router = APIRouter(prefix="/incidents", tags=["Incidents Management"])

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

class TransitionStageRequest(BaseModel):
    newStage: str  # DETECTION, TRIAGE, INVESTIGATION, CONTAINMENT, ERADICATION, RECOVERY, CLOSURE, LESSONS_LEARNED
    notes: Optional[str] = ""
    closureChecklist: Optional[Dict[str, bool]] = None

class EscalateIncidentRequest(BaseModel):
    toRole: str  # L2_ANALYST, L3_ANALYST, SOC_MANAGER, SUPER_ADMIN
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

@router.get("")
def get_incidents(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    incidents = db.query(IncidentModel).filter(
        IncidentModel.org_id == tenant_id
    ).order_by(IncidentModel.created_at.desc()).all()
    return [i.to_dict() for i in incidents]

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

    incident = IncidentModel(
        id=inc_id,
        org_id=tenant_id,
        title=req.title,
        severity=req.severity,
        priority=req.priority,
        business_impact=req.businessImpact,
        status="ACTIVE",
        lifecycle_phase="DETECTION",
        assigned_analyst=actor,
        summary=req.summary,
        affected_asset_ids=json.dumps(req.affectedAssetIds or []),
        attacker_ips=json.dumps(req.attackerIps or []),
        mitre_techniques=json.dumps(req.mitreTechniques or []),
        evidence_ids=json.dumps(req.evidenceIds or []),
        created_at=now,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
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
    return incident.to_dict()

@router.patch("/{incident_id}/status")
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
    
    incident.status = req.status
    incident.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    return incident.to_dict()

@router.post("/{incident_id}/transition-stage")
def transition_lifecycle_stage(
    incident_id: str,
    req: TransitionStageRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Transitions an incident through the 8-stage lifecycle with closure validation."""
    incident = db.query(IncidentModel).filter(
        IncidentModel.id == incident_id,
        IncidentModel.org_id == tenant_id,
    ).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    try:
        res = incident_lifecycle_engine.transition_stage(
            db=db,
            incident_id=incident_id,
            new_stage=req.newStage,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            notes=req.notes or "",
            closure_checklist=req.closureChecklist,
        )
        return res
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

@router.post("/{incident_id}/escalate")
def escalate_incident(
    incident_id: str,
    req: EscalateIncidentRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_role([
        "L1_ANALYST", "L2_ANALYST", "L3_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"
    ])),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Submits an L1/L2/L3 escalation with complete context transfer."""
    incident = db.query(IncidentModel).filter(
        IncidentModel.id == incident_id,
        IncidentModel.org_id == tenant_id,
    ).first()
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
    current_user: UserModel = Depends(require_role([
        "L1_ANALYST", "L2_ANALYST", "L3_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"
    ])),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Receiving analyst acknowledges escalation transfer and takes ownership."""
    try:
        res = escalation_engine.acknowledge_escalation(
            db=db,
            escalation_id=escalation_id,
            org_id=tenant_id,
            receiving_analyst_id=current_user.name or current_user.email,
            receiving_role=current_user.role,
        )
        return res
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
        task = incident_lifecycle_engine.add_incident_task(
            db=db,
            incident_id=incident_id,
            title=req.title,
            assigned_to=req.assignedTo,
            due_in_hours=req.dueInHours,
        )
        return task
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


class GroupAlertsRequest(BaseModel):
    alertIds: List[str]
    title: Optional[str] = None
    severity: Optional[str] = None


@router.post("/group-alerts")
def group_alerts_into_incident(
    req: GroupAlertsRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.database.models import AlertModel
    if not req.alertIds:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="alertIds cannot be empty")
    alerts = db.query(AlertModel).filter(
        AlertModel.id.in_(req.alertIds),
        AlertModel.org_id == tenant_id,
    ).all()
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
        status="ACTIVE",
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
    return inc.to_dict()

@router.post("/{incident_id}/lessons-learned")
def record_lessons_learned(
    incident_id: str,
    req: LessonsLearnedRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    try:
        res = incident_lifecycle_engine.record_lessons_learned(
            db=db,
            incident_id=incident_id,
            lessons_learned_text=req.lessonsLearned,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
        )
        return res
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


class GroupAlertsRequest(BaseModel):
    alertIds: List[str]
    title: Optional[str] = None
    severity: Optional[str] = None


@router.post("/group-alerts")
def group_alerts_into_incident(
    req: GroupAlertsRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.database.models import AlertModel
    if not req.alertIds:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="alertIds cannot be empty")
    alerts = db.query(AlertModel).filter(
        AlertModel.id.in_(req.alertIds),
        AlertModel.org_id == tenant_id,
    ).all()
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
        status="ACTIVE",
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
    return inc.to_dict()
