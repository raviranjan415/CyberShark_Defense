"""
CyberShark Defense AI — Evidence-Aware Autonomous Investigation Orchestrator Router
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database.session import get_db
from backend.database.models import UserModel
from backend.api.deps import require_permission, get_current_tenant_id
from backend.engine.investigation_orchestrator import investigation_orchestrator

router = APIRouter(prefix="/orchestrator", tags=["Evidence-Aware Investigation Orchestrator"])


class PlanRequest(BaseModel):
    incidentId: Optional[str] = None
    alertId: Optional[str] = None


class ExecuteRequest(BaseModel):
    incidentId: str
    timeoutSeconds: float = 10.0


class ReadinessRequest(BaseModel):
    incidentId: str
    actionType: str
    targetEntity: str


class OutcomeRequest(BaseModel):
    incidentId: str
    outcome: str  # TRUE_POSITIVE, FALSE_POSITIVE, INCONCLUSIVE
    notes: str = ""


@router.post("/plan")
def create_investigation_plan(
    req: PlanRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        return investigation_orchestrator.generate_investigation_plan(
            db=db,
            org_id=tenant_id,
            incident_id=req.incidentId,
            alert_id=req.alertId,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


@router.post("/execute")
def execute_autonomous_investigation(
    req: ExecuteRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        return investigation_orchestrator.execute_autonomous_investigation(
            db=db,
            org_id=tenant_id,
            actor=current_user,
            incident_id=req.incidentId,
            timeout_seconds=req.timeoutSeconds,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


@router.post("/runs/{run_id}/cancel")
def cancel_investigation_run(
    run_id: str,
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
):
    return investigation_orchestrator.cancel_investigation(run_id)


@router.post("/readiness")
def verify_response_readiness(
    req: ReadinessRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return investigation_orchestrator.verify_response_readiness(
        db=db,
        org_id=tenant_id,
        actor=current_user,
        incident_id=req.incidentId,
        action_type=req.actionType,
        target_entity=req.targetEntity,
    )


@router.post("/outcomes")
def record_outcome(
    req: OutcomeRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return investigation_orchestrator.record_investigation_outcome(
        db=db,
        org_id=tenant_id,
        actor=current_user,
        incident_id=req.incidentId,
        outcome=req.outcome,
        notes=req.notes,
    )


@router.get("/learning")
def get_learning_recommendations(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return investigation_orchestrator.get_learning_recommendations(db=db, org_id=tenant_id)


@router.get("/efficiency")
def get_efficiency_metrics(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return investigation_orchestrator.measure_efficiency(db=db, org_id=tenant_id)


@router.post("/forensics/{incident_id}")
def orchestrate_forensics(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        return investigation_orchestrator.orchestrate_forensic_collection(
            db=db,
            org_id=tenant_id,
            actor=current_user,
            incident_id=incident_id,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))


@router.post("/response-plan/{incident_id}")
def generate_response_plan(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        return investigation_orchestrator.generate_advanced_response_plan(
            db=db,
            org_id=tenant_id,
            actor=current_user,
            incident_id=incident_id,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))
