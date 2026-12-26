"""
CyberShark Defense AI — Unified Agent Lifecycle Router (`/api/v1/agents`)
Delegates directly to CyberShark Forwarder lifecycle & live CyberShark Engine APIs.
"""

from typing import Optional

from fastapi import APIRouter, Depends, Header, Request
from sqlalchemy.orm import Session

from backend.api.deps import (
    get_current_tenant_id,
    get_current_user,
    require_any_permission,
    require_permission,
)
from backend.api.routers.forwarders import (
    EnrollmentRequest,
    HeartbeatRequest,
    assign_forwarder_group,
    delete_forwarder_agent,
    enroll_forwarder,
    get_engine_forwarders_overview,
    get_forwarders_summary,
    get_onboarding_commands,
    list_forwarder_groups,
    list_forwarders,
    remove_forwarder_group,
    restart_forwarder_agent,
    revoke_forwarder,
)
from backend.api.routers.forwarders import heartbeat as forwarder_heartbeat
from backend.database.models import UserModel
from backend.database.session import get_db

router = APIRouter(prefix="/agents", tags=["Endpoint Agents"])


@router.get(
    "",
    dependencies=[
        Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE"))
    ],
)
async def list_agents(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await list_forwarders(db=db, tenant_id=tenant_id)


@router.get(
    "/summary",
    dependencies=[
        Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE"))
    ],
)
async def agents_summary(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await get_forwarders_summary(db=db, tenant_id=tenant_id)


@router.get(
    "/overview",
    dependencies=[
        Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE"))
    ],
)
async def agents_live_overview(
    status_filter: Optional[str] = None,
    group: Optional[str] = None,
    search: Optional[str] = None,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await get_engine_forwarders_overview(
        status_filter=status_filter,
        group=group,
        search=search,
        current_user=current_user,
        tenant_id=tenant_id,
    )


@router.get(
    "/groups",
    dependencies=[
        Depends(require_any_permission("VIEW_ALERTS", "VIEW_AUDIT", "VIEW_PROVENANCE"))
    ],
)
async def agents_groups(
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await list_forwarder_groups(current_user=current_user, tenant_id=tenant_id)


@router.get("/onboarding/commands")
def agents_onboarding_commands(
    request: Request,
    group: str = "default",
    agentName: Optional[str] = None,
    serverHost: Optional[str] = None,
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return get_onboarding_commands(
        request=request,
        group=group,
        agentName=agentName,
        serverHost=serverHost,
        current_user=current_user,
        tenant_id=tenant_id,
    )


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
    return revoke_forwarder(
        forwarder_id=agent_id, db=db, current_user=current_user, tenant_id=tenant_id
    )


@router.post("/{agent_id}/restart")
async def restart_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await restart_forwarder_agent(
        forwarder_id=agent_id, db=db, current_user=current_user, tenant_id=tenant_id
    )


@router.delete("/{agent_id}")
async def delete_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await delete_forwarder_agent(
        forwarder_id=agent_id, db=db, current_user=current_user, tenant_id=tenant_id
    )


@router.put("/{agent_id}/group/{group_id}")
async def assign_agent_group(
    agent_id: str,
    group_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await assign_forwarder_group(
        forwarder_id=agent_id,
        group_id=group_id,
        db=db,
        current_user=current_user,
        tenant_id=tenant_id,
    )


@router.delete("/{agent_id}/group/{group_id}")
async def remove_agent_group(
    agent_id: str,
    group_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return await remove_forwarder_group(
        forwarder_id=agent_id,
        group_id=group_id,
        db=db,
        current_user=current_user,
        tenant_id=tenant_id,
    )
