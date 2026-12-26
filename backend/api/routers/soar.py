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
from backend.database.models import (
    AlertModel,
    AssetModel,
    IncidentModel,
    PlaybookDefinitionModel,
    SOARActionModel,
    SOAREmergencyStopModel,
    UserModel,
)
from backend.api.deps import get_current_user, require_permission, require_any_permission, get_current_tenant_id, verify_tenant_access
from backend.engine.soar_engine import soar_engine, HIGH_IMPACT_ACTION_TYPES, PLAYBOOKS, validate_playbook_dag
from backend.api.deps import effective_permissions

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
    idempotencyKey: Optional[str] = None
    playbookId: Optional[str] = None
    playbookVersion: str = "1.0.0"
    parameters: Optional[Dict[str, Any]] = None
    requireSupervisorApproval: bool = False


class EmergencyStopRequest(BaseModel):
    active: bool
    reason: str = "SOC manual safety halt"


class PlaybookDefinitionCreateRequest(BaseModel):
    name: str
    category: str = "RESPONSE"
    description: str = ""
    triggerType: str = "ALERT"
    nodes: List[Dict[str, Any]]
    edges: List[Dict[str, Any]] = []
    requiresApproval: bool = True
    approvalRoleRequired: str = "L3_ANALYST"
    requireSupervisorApproval: bool = False
    isEnabled: bool = True


class PlaybookDefinitionUpdateRequest(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    triggerType: Optional[str] = None
    nodes: Optional[List[Dict[str, Any]]] = None
    edges: Optional[List[Dict[str, Any]]] = None
    requiresApproval: Optional[bool] = None
    approvalRoleRequired: Optional[str] = None
    requireSupervisorApproval: Optional[bool] = None
    isEnabled: Optional[bool] = None


class EvidenceBeforeActionRequest(BaseModel):
    incidentId: str
    actionType: str  # ISOLATE_ENDPOINT, REVOKE_USER_SESSION, BLOCK_IP, KILL_PROCESS
    targetEntity: str
    targetType: str = "ENDPOINT"
    emergencyOverride: bool = False


@router.get("/soar/actions")
def get_action_requests(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(
        require_any_permission(
            "SOAR_EXECUTE_ACTION",
            "SOAR_APPROVE_ACTION",
            "SOAR_REQUEST_ACTION",
            "EXECUTE_PLAYBOOKS",
            "MANAGE_POLICIES",
        )
    ),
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
    if req.agentId:
        from backend.database.models import ForwarderModel
        if not db.query(ForwarderModel.id).filter_by(org_id=tenant_id, id=req.agentId, revoked_at=None).filter(
                ForwarderModel.status != "REVOKED").first():
            raise HTTPException(403, "Target agent is not active in this organization")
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
    try:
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
            idempotency_key=req.idempotencyKey,
            playbook_id=req.playbookId,
            playbook_version=req.playbookVersion,
            parameters=req.parameters,
            require_supervisor_approval=req.requireSupervisorApproval,
        )
    except ValueError as ve:
        code = status.HTTP_423_LOCKED if "emergency stop" in str(ve).lower() else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=str(ve))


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

    actor_name = current_user.name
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
        code = status.HTTP_423_LOCKED if "emergency stop" in str(ve).lower() else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=str(ve))
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.post("/soar/actions/{action_id}/verify-outcome")
async def verify_soar_action_outcome(
    action_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_any_permission("SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION", "INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    verify_tenant_access(action.org_id, tenant_id)
    res = await soar_engine.verify_action_outcome(
        db=db,
        org_id=tenant_id,
        action_id=action_id,
        actor_name=current_user.name or current_user.email,
        actor_role=current_user.role,
    )
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.get("/soar/emergency-stop")
def get_soar_emergency_stop(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    row = db.query(SOAREmergencyStopModel).filter(SOAREmergencyStopModel.org_id == tenant_id).first()
    if not row:
        return {"orgId": tenant_id, "active": False, "reason": None, "toggledBy": None, "toggledAt": None}
    return {
        "orgId": row.org_id,
        "active": bool(row.active),
        "reason": row.reason,
        "toggledBy": row.toggled_by,
        "toggledAt": row.toggled_at.isoformat() if row.toggled_at else None,
    }


@router.post("/soar/emergency-stop")
def toggle_soar_emergency_stop(
    req: EmergencyStopRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_APPROVE_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import datetime
    from backend.engine.audit_logger import log_audit_event

    now = datetime.datetime.now(datetime.timezone.utc)
    row = db.query(SOAREmergencyStopModel).filter(SOAREmergencyStopModel.org_id == tenant_id).first()
    if not row:
        row = SOAREmergencyStopModel(org_id=tenant_id)
        db.add(row)
    row.active = bool(req.active)
    row.reason = (req.reason or "").strip() or "SOC manual kill switch"
    row.toggled_by = current_user.name or current_user.email
    row.toggled_at = now
    db.commit()
    db.refresh(row)
    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="SOAR_EMERGENCY_STOP_ENABLED" if row.active else "SOAR_EMERGENCY_STOP_CLEARED",
        entity_type="SOAR_POLICY",
        entity_id=tenant_id,
        status="ACTIVE" if row.active else "CLEARED",
        org_id=tenant_id,
        metadata={"reason": row.reason},
    )
    return {
        "orgId": row.org_id,
        "active": bool(row.active),
        "reason": row.reason,
        "toggledBy": row.toggled_by,
        "toggledAt": row.toggled_at.isoformat() if row.toggled_at else None,
    }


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
    actor_name = current_user.name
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
    actor_name = current_user.name
    res = soar_engine.rollback_action(action_id, actor_name, operator_role=current_user.role)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.post("/soar/evidence-before-action", dependencies=[Depends(require_permission("SOAR_REQUEST_ACTION"))])
def execute_evidence_before_action(
    req: EvidenceBeforeActionRequest,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
    current_user: UserModel = Depends(get_current_user),
):
    """Executes the mandatory 12-Step Evidence-Before-Action containment sequence."""
    analyst_name = current_user.name
    analyst_role = current_user.role

    permissions = effective_permissions(current_user)
    if req.emergencyOverride and (analyst_role != "SUPER_ADMIN" or "SOAR_APPROVE_ACTION" not in permissions):
        raise HTTPException(403, "Emergency override requires a super administrator")
    if not db.query(IncidentModel.id).filter_by(id=req.incidentId, org_id=tenant_id).first():
        raise HTTPException(404, "Incident not found")
    req.actionType = req.actionType.strip().upper()
    if req.actionType not in HIGH_IMPACT_ACTION_TYPES and "SOAR_EXECUTE_ACTION" not in permissions:
        raise HTTPException(403, "Execution permission required")
    force_request = not {"SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION"}.issubset(permissions)
    res = soar_engine.execute_evidence_before_action(
        request_only=force_request,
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
def get_playbooks(
    current_user: UserModel = Depends(
        require_any_permission(
            "SOAR_EXECUTE_ACTION",
            "SOAR_APPROVE_ACTION",
            "SOAR_REQUEST_ACTION",
            "EXECUTE_PLAYBOOKS",
            "MANAGE_POLICIES",
        )
    )
):
    return soar_engine.get_playbooks()


@router.get("/policies")
def get_policies(
    current_user: UserModel = Depends(
        require_any_permission(
            "SOAR_EXECUTE_ACTION",
            "SOAR_APPROVE_ACTION",
            "SOAR_REQUEST_ACTION",
            "EXECUTE_PLAYBOOKS",
            "MANAGE_POLICIES",
        )
    )
):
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
            require_permission("SOAR_REQUEST_ACTION")(current_user)
            res = execute_evidence_before_action(EvidenceBeforeActionRequest(
                incidentId=req.incidentId, actionType=action_type, targetEntity=req.targetEntity
            ), db, tenant_id, current_user)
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


def _ensure_seeded_definitions(db: Session, tenant_id: str) -> List[PlaybookDefinitionModel]:
    import json
    rows = db.query(PlaybookDefinitionModel).filter(PlaybookDefinitionModel.org_id == tenant_id).all()
    if not rows:
        for tpl in PLAYBOOKS:
            db.add(
                PlaybookDefinitionModel(
                    id=f"{tpl['id']}-{tenant_id[-4:].upper()}",
                    org_id=tenant_id,
                    name=tpl["name"],
                    category=tpl["category"],
                    version=tpl.get("version", "2.0.0"),
                    description=tpl["description"],
                    trigger_type="ALERT",
                    nodes_json=json.dumps(tpl["nodes"]),
                    edges_json=json.dumps(tpl["edges"]),
                    requires_approval=bool(tpl.get("requiresApproval", True)),
                    approval_role=tpl.get("approvalRoleRequired", "L3_ANALYST"),
                    require_supervisor_approval=(tpl.get("approvalRoleRequired") == "SOC_MANAGER"),
                    is_enabled=True,
                    is_emergency_stopped=False,
                    created_by="SYSTEM_TEMPLATE",
                )
            )
        db.commit()
        rows = db.query(PlaybookDefinitionModel).filter(PlaybookDefinitionModel.org_id == tenant_id).all()
    return rows


@router.get("/soar/playbook-definitions")
def list_playbook_definitions(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = _ensure_seeded_definitions(db, tenant_id)
    return [r.to_dict() for r in rows]


@router.post("/soar/playbook-definitions", status_code=status.HTTP_201_CREATED)
def create_playbook_definition(
    req: PlaybookDefinitionCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_POLICIES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import json, uuid
    from backend.engine.audit_logger import log_audit_event

    try:
        validate_playbook_dag(req.nodes, req.edges)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

    pid = f"PBD-{uuid.uuid4().hex[:8].upper()}"
    row = PlaybookDefinitionModel(
        id=pid,
        org_id=tenant_id,
        name=req.name.strip(),
        category=req.category.strip().upper(),
        version="1.0.0",
        description=req.description.strip(),
        trigger_type=req.triggerType.strip().upper(),
        nodes_json=json.dumps(req.nodes),
        edges_json=json.dumps(req.edges),
        requires_approval=bool(req.requiresApproval),
        approval_role=req.approvalRoleRequired.strip().upper(),
        require_supervisor_approval=bool(req.requireSupervisorApproval),
        is_enabled=bool(req.isEnabled),
        is_emergency_stopped=False,
        created_by=current_user.name or current_user.email,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="PLAYBOOK_DEFINITION_CREATED",
        entity_type="PLAYBOOK_DEFINITION",
        entity_id=pid,
        org_id=tenant_id,
        metadata={"name": row.name, "nodes": len(req.nodes)},
    )
    return row.to_dict()


@router.put("/soar/playbook-definitions/{playbook_id}")
def update_playbook_definition(
    playbook_id: str,
    req: PlaybookDefinitionUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_POLICIES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import json
    from backend.engine.audit_logger import log_audit_event

    row = db.query(PlaybookDefinitionModel).filter(
        PlaybookDefinitionModel.id == playbook_id, PlaybookDefinitionModel.org_id == tenant_id
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook definition not found")

    next_nodes = req.nodes if req.nodes is not None else json.loads(row.nodes_json or "[]")
    next_edges = req.edges if req.edges is not None else json.loads(row.edges_json or "[]")
    try:
        validate_playbook_dag(next_nodes, next_edges)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

    if req.name is not None:
        row.name = req.name.strip()
    if req.category is not None:
        row.category = req.category.strip().upper()
    if req.description is not None:
        row.description = req.description.strip()
    if req.triggerType is not None:
        row.trigger_type = req.triggerType.strip().upper()
    if req.nodes is not None:
        row.nodes_json = json.dumps(req.nodes)
    if req.edges is not None:
        row.edges_json = json.dumps(req.edges)
    if req.requiresApproval is not None:
        row.requires_approval = bool(req.requiresApproval)
    if req.approvalRoleRequired is not None:
        row.approval_role = req.approvalRoleRequired.strip().upper()
    if req.requireSupervisorApproval is not None:
        row.require_supervisor_approval = bool(req.requireSupervisorApproval)
    if req.isEnabled is not None:
        row.is_enabled = bool(req.isEnabled)

    parts = (row.version or "1.0.0").split(".")
    try:
        parts[-1] = str(int(parts[-1]) + 1)
        row.version = ".".join(parts)
    except Exception:
        row.version = "1.0.1"

    db.commit()
    db.refresh(row)
    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="PLAYBOOK_DEFINITION_UPDATED",
        entity_type="PLAYBOOK_DEFINITION",
        entity_id=playbook_id,
        org_id=tenant_id,
        metadata={"version": row.version},
    )
    return row.to_dict()


@router.post("/soar/playbook-definitions/{playbook_id}/execute")
def execute_playbook_definition(
    playbook_id: str,
    req: PlaybookExecuteRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    import json
    from backend.engine.audit_logger import log_audit_event

    stop = db.query(SOAREmergencyStopModel).filter(SOAREmergencyStopModel.org_id == tenant_id).first()
    if stop and bool(stop.active):
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail=f"SOAR emergency stop active: {stop.reason}")

    row = db.query(PlaybookDefinitionModel).filter(
        PlaybookDefinitionModel.id == playbook_id, PlaybookDefinitionModel.org_id == tenant_id
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook definition not found")
    if not row.is_enabled or row.is_emergency_stopped:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Playbook is disabled or stopped.")

    nodes = json.loads(row.nodes_json or "[]")
    queued_actions: List[Dict[str, Any]] = []
    for idx, node in enumerate(nodes):
        if str(node.get("type") or "").upper() == "RESPONSE_ACTION":
            act_type = str(node.get("actionType") or "RUN_FIM_SCAN").upper()
            try:
                queued = soar_engine.create_action_request(
                    db=db,
                    org_id=tenant_id,
                    incident_id=req.incidentId,
                    action_type=act_type,
                    target_entity=req.targetEntity,
                    target_type="ENDPOINT",
                    analyst_name=current_user.name or current_user.email,
                    analyst_role=current_user.role,
                    playbook_id=row.id,
                    playbook_version=row.version,
                    require_supervisor_approval=bool(row.require_supervisor_approval),
                    idempotency_key=f"{row.id}:{row.version}:{req.incidentId}:{idx}:{req.targetEntity}",
                )
                queued_actions.append(queued)
            except ValueError as ve:
                raise HTTPException(status_code=status.HTTP_423_LOCKED, detail=str(ve))

    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="PLAYBOOK_DAG_EXECUTED",
        entity_type="PLAYBOOK_DEFINITION",
        entity_id=row.id,
        org_id=tenant_id,
        metadata={"incidentId": req.incidentId, "version": row.version, "queuedActions": len(queued_actions)},
    )
    return {
        "playbookId": row.id,
        "version": row.version,
        "queuedActions": queued_actions,
        "stepsEvaluated": len(nodes),
    }


class StartPlaybookRunRequest(BaseModel):
    playbookId: str = "PB-DEFAULT"
    incidentId: str
    targetEntity: str
    mode: str = "MANUAL"  # MANUAL | AI_ASSISTED | AUTO_EXECUTE
    steps: Optional[List[Dict[str, Any]]] = None
    pauseAfterStep: Optional[int] = None
    simulateFailureStep: Optional[int] = None
    simulateInFlightStep: Optional[int] = None
    simulateAiUnavailable: bool = False


class RunStepRequest(BaseModel):
    manualNote: Optional[str] = None
    simulateFailure: bool = False


class RunAIDecisionRequest(BaseModel):
    decision: str  # accept | reject | edit | skip
    reason: str = ""
    editedNote: str = ""


class RunSkipStopRequest(BaseModel):
    reason: str = "Analyst decision"


class RunRollbackRequest(BaseModel):
    simulateCompensationFailure: bool = False


@router.post("/soar/actions/{action_id}/retry")
def retry_soar_action(
    action_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_REQUEST_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        res = soar_engine.retry_action(
            db, tenant_id, action_id, current_user.name or current_user.email, current_user.role
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(ve))
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res


@router.get("/soar/runs")
def list_playbook_runs(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.database.models import PlaybookRunModel
    rows = (
        db.query(PlaybookRunModel)
        .filter(PlaybookRunModel.org_id == tenant_id)
        .order_by(PlaybookRunModel.created_at.desc())
        .all()
    )
    return [r.to_dict() for r in rows]


@router.get("/soar/runs/{run_id}")
def get_playbook_run(
    run_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.database.models import PlaybookRunModel
    row = db.query(PlaybookRunModel).filter(PlaybookRunModel.id == run_id, PlaybookRunModel.org_id == tenant_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook run not found")
    return row.to_dict()


@router.post("/soar/runs")
def start_playbook_run(
    req: StartPlaybookRunRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    try:
        return playbook_orchestrator.start_run(
            db,
            tenant_id,
            playbook_id=req.playbookId,
            incident_id=req.incidentId,
            target_entity=req.targetEntity,
            mode=req.mode,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            steps_override=req.steps,
            pause_after_step=req.pauseAfterStep,
            simulate_failure_step=req.simulateFailureStep,
            simulate_in_flight_step=req.simulateInFlightStep,
            simulate_ai_unavailable=req.simulateAiUnavailable,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/soar/runs/{run_id}/ask-ai")
def ask_ai_on_run(
    run_id: str,
    stepIndex: Optional[int] = None,
    simulateAiUnavailable: bool = False,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    try:
        res = playbook_orchestrator.ask_ai(
            db, tenant_id, run_id, current_user.name or current_user.email, current_user.role,
            step_index=stepIndex, simulate_ai_unavailable=simulateAiUnavailable,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/steps/{step_index}/run")
def run_playbook_step(
    run_id: str,
    step_index: int,
    req: Optional[RunStepRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    body = req or RunStepRequest()
    try:
        res = playbook_orchestrator.run_step(
            db, tenant_id, run_id, step_index, current_user.name or current_user.email, current_user.role,
            manual_note=body.manualNote, simulate_failure=body.simulateFailure,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/steps/{step_index}/ai-decision")
def ai_decision_on_step(
    run_id: str,
    step_index: int,
    req: RunAIDecisionRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    try:
        res = playbook_orchestrator.ai_decision(
            db, tenant_id, run_id, step_index, req.decision,
            current_user.name or current_user.email, current_user.role,
            reason=req.reason, edited_note=req.editedNote,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/steps/{step_index}/skip")
def skip_playbook_step(
    run_id: str,
    step_index: int,
    req: RunSkipStopRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    try:
        res = playbook_orchestrator.skip_step(
            db, tenant_id, run_id, step_index, req.reason, current_user.name or current_user.email, current_user.role
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/steps/{step_index}/retry")
def retry_playbook_step(
    run_id: str,
    step_index: int,
    req: Optional[RunStepRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    body = req or RunStepRequest()
    try:
        res = playbook_orchestrator.retry_step(
            db, tenant_id, run_id, step_index, current_user.name or current_user.email, current_user.role,
            simulate_failure=body.simulateFailure,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/pause")
def pause_playbook_run(
    run_id: str,
    req: Optional[RunSkipStopRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    res = playbook_orchestrator.pause_run(
        db, tenant_id, run_id, current_user.name or current_user.email, current_user.role,
        reason=(req.reason if req else "Operator paused run"),
    )
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/resume")
def resume_playbook_run(
    run_id: str,
    req: Optional[RunSkipStopRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    try:
        res = playbook_orchestrator.resume_or_automate_remaining(
            db, tenant_id, run_id, current_user.name or current_user.email, current_user.role,
            reason=(req.reason if req else "Resumed automation for remaining steps"),
        )
    except ValueError as ve:
        raise HTTPException(status_code=409, detail=str(ve))
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/takeover")
def take_manual_control_of_run(
    run_id: str,
    req: Optional[RunSkipStopRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    res = playbook_orchestrator.take_manual_control(
        db, tenant_id, run_id, current_user.name or current_user.email, current_user.role,
        reason=(req.reason if req else "Operator took manual control"),
    )
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/investigate-manually")
def investigate_run_manually(
    run_id: str,
    req: Optional[RunSkipStopRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    res = playbook_orchestrator.investigate_manually(
        db, tenant_id, run_id, (req.reason if req else "Manual analyst investigation started"),
        current_user.name or current_user.email, current_user.role,
    )
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/rollback")
def rollback_playbook_run(
    run_id: str,
    req: Optional[RunRollbackRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("SOAR_APPROVE_ACTION")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    res = playbook_orchestrator.rollback_run(
        db, tenant_id, run_id, current_user.name or current_user.email, current_user.role,
        simulate_compensation_failure=bool(req and req.simulateCompensationFailure),
    )
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res


@router.post("/soar/runs/{run_id}/stop")
def stop_playbook_run(
    run_id: str,
    req: Optional[RunSkipStopRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("EXECUTE_PLAYBOOKS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.playbook_orchestrator import playbook_orchestrator
    res = playbook_orchestrator.stop_run(
        db, tenant_id, run_id, (req.reason if req else "Emergency run stop"),
        current_user.name or current_user.email, current_user.role,
    )
    if not res:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return res
