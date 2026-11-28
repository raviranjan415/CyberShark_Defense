"""
CyberShark Defense AI — Unified Agent Lifecycle Router (`/api/v1/agents`)
Delegates directly to the authoritative ForwarderModel lifecycle in `forwarders.py`.
"""

from typing import Optional
from fastapi import APIRouter, Depends, Header
from sqlalchemy.orm import Session

from backend.database.session import get_db
from backend.database.models import UserModel
from backend.api.deps import get_current_tenant_id, require_permission
from backend.api.routers.forwarders import (
    EnrollmentRequest,
    HeartbeatRequest,
    list_forwarders,
    enroll_forwarder,
    heartbeat as forwarder_heartbeat,
    revoke_forwarder,
)

router = APIRouter(prefix="/agents", tags=["Endpoint Agents"])


@router.get("")
def list_agents(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return list_forwarders(db=db, tenant_id=tenant_id)


@router.post("/enroll")
def enroll_agent(req: EnrollmentRequest, db: Session = Depends(get_db)):
    return enroll_forwarder(req=req, db=db)


@router.post("/{agent_id}/heartbeat")
def agent_heartbeat(
    agent_id: str,
    req: HeartbeatRequest,
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    req.forwarderId = agent_id
    return forwarder_heartbeat(req=req, db=db, authorization=authorization)


@router.post("/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return revoke_forwarder(forwarder_id=agent_id, db=db, current_user=current_user, tenant_id=tenant_id)
