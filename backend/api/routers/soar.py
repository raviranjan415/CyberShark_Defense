"""
CyberShark Defense AI — SOAR Automation & Policy Router
Provides playbook orchestration, dry-run simulation previews, human approval gates,
CyberShark Engine Active Response execution, and the 12-Step Evidence-Before-Action sequence.
"""

from typing import Optional, Dict, Any, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import SOARActionModel, UserModel, AlertModel, AssetModel, IncidentModel
from backend.api.deps import get_current_user, require_permission, get_current_tenant_id, verify_tenant_access
from backend.engine.soar_engine import soar_engine

router = APIRouter(tags=["SOAR Automation & Policies"])


class ApprovalRequest(BaseModel):
    approverName: Optional[str] = None
    dryRun: bool = False


class RejectionRequest(BaseModel):
    rejectorName: Optional[str] = None


class CreateSoarActionRequest(BaseModel):
    incidentId: str
    actionType: str  # BLOCK_IP, BLOCK_IP_FIREWALL, ISOLATE_ENDPOINT, RESTART_AGENT, RUN_FIM_SCAN
    targetEntity: str
    targetType: str = "ENDPOINT"
    agentId: Optional[str] = None
    ttlSeconds: int = 3600
    dryRun: bool = False


class EvidenceBeforeActionRequest(BaseModel):
    incidentId: str
    actionType: str  # ISOLATE_ENDPOINT, REVOKE_USER_SESSION, BLOCK_IP, KILL_PROCESS
    targetEntity: str
    targetType: str = "ENDPOINT"
    emergencyOverride: bool = False


@router.get("/soar/actions")
def get_action_requests(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    actions = db.query(SOARActionModel).filter(SOARActionModel.org_id == tenant_id).all()
    return [a.to_dict() for a in actions]


@router.post("/soar/actions")
def create_or_simulate_soar_action(
    req: CreateSoarActionRequest,
    dry_run: Optional[bool] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_EXECUTE_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Queue a SOAR Active Response action behind approval gate or return non-mutating dry-run simulation."""
    is_dry = req.dryRun if dry_run is None else bool(dry_run)
    if is_dry:
        return soar_engine.simulate_action(
            db=db,
            org_id=tenant_id,
            action_type=req.actionType,
            target_entity=req.targetEntity,
            target_type=req.targetType,
            incident_id=req.incidentId,
            agent_id=req.agentId,
            ttl_seconds=req.ttlSeconds,
        )
    return soar_engine.create_action_request(
        db=db,
        org_id=tenant_id,
        incident_id=req.incidentId,
        action_type=req.actionType,
        target_entity=req.targetEntity,
        target_type=req.targetType,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        agent_id=req.agentId,
        ttl_seconds=req.ttlSeconds,
    )


@router.post("/soar/actions/{action_id}/dry-run")
async def dry_run_soar_action(
    action_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    verify_tenant_access(action.org_id, tenant_id)
    res = await soar_engine.approve_and_dispatch_action(
        db=db,
        org_id=tenant_id,
        action_id=action_id,
        approver_name=current_user.name or current_user.email,
        approver_role=current_user.role,
        dry_run=True,
    )
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.post("/soar/actions/{action_id}/approve")
async def approve_action(
    action_id: str,
    req: Optional[ApprovalRequest] = None,
    dry_run: Optional[bool] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_APPROVE_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    verify_tenant_access(action.org_id, tenant_id)

    actor_name = (req.approverName if req and req.approverName else None) or current_user.name
    is_dry = bool(req.dryRun) if (req and dry_run is None) else bool(dry_run)
    try:
        res = await soar_engine.approve_and_dispatch_action(
            db=db,
            org_id=tenant_id,
            action_id=action_id,
            approver_name=actor_name,
            approver_role=current_user.role,
            dry_run=is_dry,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.post("/soar/actions/{action_id}/reject")
def reject_action(
    action_id: str,
    req: Optional[RejectionRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_APPROVE_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    verify_tenant_access(action.org_id, tenant_id)
    actor_name = (req.rejectorName if req and req.rejectorName else None) or current_user.name
    res = soar_engine.reject_action(action_id, actor_name, rejector_role=current_user.role)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.post("/soar/actions/{action_id}/rollback")
def rollback_action(
    action_id: str,
    req: Optional[ApprovalRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_APPROVE_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    verify_tenant_access(action.org_id, tenant_id)
    actor_name = (req.approverName if req and req.approverName else None) or current_user.name
    res = soar_engine.rollback_action(action_id, actor_name, operator_role=current_user.role)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.post("/soar/evidence-before-action")
def execute_evidence_before_action(
    req: EvidenceBeforeActionRequest,
    current_user: UserModel = Depends(get_current_user),
):
    """Executes the mandatory 12-Step Evidence-Before-Action containment sequence."""
    analyst_name = current_user.name
    analyst_role = current_user.role

    res = soar_engine.execute_evidence_before_action(
        incident_id=req.incidentId,
        action_type=req.actionType,
        target_entity=req.targetEntity,
        target_type=req.targetType,
        analyst_name=analyst_name,
        analyst_role=analyst_role,
        emergency_override=req.emergencyOverride,
    )
    if not res.get("success") and not res.get("awaitingApproval"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.get("error", "Failed to execute sequence."))
    return res


@router.get("/soar/playbooks")
def get_playbooks(current_user: UserModel = Depends(get_current_user)):
    return soar_engine.get_playbooks()


@router.get("/policies")
def get_policies(current_user: UserModel = Depends(get_current_user)):
    return soar_engine.get_policies()


@router.post("/policies/simulate/{scenario_id}")
def simulate_policy_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_POLICIES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    assets = db.query(AssetModel).filter(AssetModel.org_id == tenant_id).all()
    open_incidents = db.query(IncidentModel).filter(
        IncidentModel.org_id == tenant_id,
        IncidentModel.status != "CLOSED",
    ).count()
    high_alerts = db.query(AlertModel).filter(
        AlertModel.org_id == tenant_id,
        AlertModel.severity.in_(["critical", "high"]),
    ).count()
    avg_risk = round(sum(a.risk_score or 0 for a in assets) / max(len(assets), 1))
    simulated_risk = max(5, round(avg_risk * 0.45)) if assets else 0
    return {
        "id": scenario_id,
        "title": "Strict Zero-Trust Containment Simulation",
        "scenarioDescription": f"Impact analysis across {len(assets)} assets and {high_alerts} high/critical alerts in {tenant_id}.",
        "currentRiskScore": avg_risk,
        "simulatedRiskScore": simulated_risk,
        "affectedAssetCount": len([a for a in assets if (a.risk_score or 0) >= 60]),
        "potentialIncidentCount": open_incidents,
        "evidenceConfidence": round(sum(a.evidence_trust_score or 0 for a in assets) / max(len(assets), 1)) if assets else 0,
        "simulationAssumptions": [
            "Computed from live tenant asset risk scores and active high/critical alert counts",
            "Assumes CyberShark forwarder heartbeat communication remains allowlisted during isolation",
        ],
    }


class PlaybookCreateRequest(BaseModel):
    name: str
    description: str = ""
    triggerType: str = "MANUAL"
    operationalMode: str = "SUPERVISED"
    steps: List[Dict[str, Any]]


class PlaybookExecuteRequest(BaseModel):
    incidentId: str
    targetEntity: str


@router.post("/playbooks", status_code=status.HTTP_201_CREATED)
@router.post("/soar/playbooks", status_code=status.HTTP_201_CREATED)
def create_playbook(
    req: PlaybookCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_POLICIES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import json, uuid
    from backend.database.models import PlaybookModel
    pid = f"PB-{uuid.uuid4().hex[:6].upper()}"
    pb = PlaybookModel(
        id=pid,
        org_id=tenant_id,
        name=req.name,
        description=req.description,
        trigger_type=req.triggerType,
        operational_mode=req.operationalMode,
        steps_json=json.dumps(req.steps),
        is_enabled=True,
    )
    db.add(pb)
    db.commit()
    db.refresh(pb)
    return pb.to_dict()


@router.post("/soar/playbooks/{playbook_id}/execute")
def execute_playbook(
    playbook_id: str,
    req: PlaybookExecuteRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import json
    from backend.database.models import PlaybookModel
    from backend.engine.audit_logger import log_audit_event
    pb = db.query(PlaybookModel).filter(
        PlaybookModel.id == playbook_id,
        PlaybookModel.org_id == tenant_id,
    ).first()
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    steps = json.loads(pb.steps_json or "[]")
    executed_steps = []
    for idx, step in enumerate(steps):
        action_type = step.get("actionType", "LOG_NOTE")
        if action_type in ("ISOLATE_ENDPOINT", "BLOCK_IP", "BLOCK_IP_FIREWALL", "REVOKE_USER_SESSION", "KILL_PROCESS", "RESTART_AGENT", "RUN_FIM_SCAN"):
            res = soar_engine.execute_evidence_before_action(
                incident_id=req.incidentId,
                action_type=action_type,
                target_entity=req.targetEntity,
                target_type="ENDPOINT",
                analyst_name=current_user.name,
                analyst_role=current_user.role,
            )
            executed_steps.append({"step": idx + 1, "actionType": action_type, "result": res})
        else:
            executed_steps.append({"step": idx + 1, "actionType": action_type, "status": "COMPLETED"})
    log_audit_event(
        db=db,
        actor=current_user.name,
        actor_role=current_user.role,
        action="PLAYBOOK_EXECUTED",
        entity_type="PLAYBOOK",
        entity_id=playbook_id,
        org_id=tenant_id,
        metadata={"incidentId": req.incidentId, "stepsExecuted": len(executed_steps)},
    )
    return {"playbookId": playbook_id, "stepsExecuted": len(executed_steps), "results": executed_steps}
