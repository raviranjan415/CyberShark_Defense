"""
CyberShark Defense AI — SOAR Automation & Policy Router
Provides playbook orchestration, approval gates, policy simulation, and the 12-Step Evidence-Before-Action sequence.
"""

from typing import Optional, Dict, Any, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import SOARActionModel, UserModel
from backend.api.deps import get_current_user
from backend.engine.soar_engine import soar_engine

router = APIRouter(tags=["SOAR Automation & Policies"])

class ApprovalRequest(BaseModel):
    approverName: str = "Sarah Vance"

class RejectionRequest(BaseModel):
    rejectorName: str = "Sarah Vance"

class EvidenceBeforeActionRequest(BaseModel):
    incidentId: str
    actionType: str  # ISOLATE_ENDPOINT, REVOKE_USER_SESSION, BLOCK_IP, KILL_PROCESS
    targetEntity: str
    targetType: str = "ENDPOINT"
    emergencyOverride: bool = False

@router.get("/soar/actions")
def get_action_requests(db: Session = Depends(get_db)):
    actions = db.query(SOARActionModel).all()
    return [a.to_dict() for a in actions]

@router.post("/soar/actions/{action_id}/approve")
def approve_action(action_id: str, req: ApprovalRequest):
    res = soar_engine.approve_action(action_id, req.approverName)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res

@router.post("/soar/actions/{action_id}/reject")
def reject_action(action_id: str, req: RejectionRequest):
    res = soar_engine.reject_action(action_id, req.rejectorName)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res

@router.post("/soar/actions/{action_id}/rollback")
def rollback_action(action_id: str, req: ApprovalRequest):
    res = soar_engine.rollback_action(action_id, req.approverName)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SOAR Action not found")
    return res

@router.post("/soar/evidence-before-action")
def execute_evidence_before_action(
    req: EvidenceBeforeActionRequest,
    current_user: UserModel = Depends(get_current_user),
):
    """Executes the mandatory 12-Step Evidence-Before-Action containment sequence."""
    analyst_name = current_user.name if current_user else "System Automator"
    analyst_role = current_user.role if current_user else "L3_ANALYST"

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
def get_playbooks():
    return soar_engine.get_playbooks()

@router.get("/policies")
def get_policies():
    return soar_engine.get_policies()

@router.post("/policies/simulate/{scenario_id}")
def simulate_policy_scenario(scenario_id: str):
    return {
        "id": scenario_id,
        "title": "Strict Zero-Trust Containment Simulation",
        "scenarioDescription": "Simulated impact of enforcing strict automated containment on external C2 connections.",
        "currentRiskScore": 78,
        "simulatedRiskScore": 24,
        "affectedAssetCount": 1,
        "potentialIncidentCount": 0,
        "evidenceConfidence": 96,
        "simulationAssumptions": [
            "Assumes edge firewall drop rules take effect in < 500ms",
            "Assumes CyberShark forwarder heartbeat communication port 8080 is allowlisted"
        ],
        "projectedThreatDetections": [
            "Proactively prevents lateral movement across internal VLAN 4",
            "Eliminates active C2 beaconing to 198.51.100.24"
        ]
    }
