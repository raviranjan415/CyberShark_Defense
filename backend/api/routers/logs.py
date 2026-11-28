"""
CyberShark Defense AI — High-Speed Log Search Router (/api/v1/logs/search)
"""

import datetime
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.config import settings
from backend.database.models import UserModel
from backend.api.deps import require_permission, get_current_tenant_id
from backend.infrastructure.opensearch import opensearch_service
from backend.engine.event_store import event_store

router = APIRouter(prefix="/logs", tags=["Log Search"])


class LogSearchRequest(BaseModel):
    query: Optional[str] = Field(default=None, max_length=512)
    startTime: Optional[str] = None
    endTime: Optional[str] = None
    severity: Optional[str] = None
    agentId: Optional[str] = None
    hostname: Optional[str] = None
    sourceIp: Optional[str] = None
    destinationIp: Optional[str] = None
    user: Optional[str] = None
    eventId: Optional[str] = None
    page: int = Field(default=1, ge=1, le=200)
    size: int = Field(default=50, ge=1, le=500)
    sortOrder: str = Field(default="desc")


@router.post("/search")
def search_logs(
    req: LogSearchRequest,
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Search security logs with tenant isolation, key:value filters, pagination, and histogram.
    Uses OpenSearch when enabled; falls back to indexed EventStore only when OpenSearch is disabled.
    """
    if settings.OPENSEARCH_ENABLED:
        try:
            return opensearch_service.search_logs(
                org_id=tenant_id,
                start_time=req.startTime,
                end_time=req.endTime,
                severity=req.severity,
                agent_id=req.agentId,
                hostname=req.hostname,
                source_ip=req.sourceIp,
                destination_ip=req.destinationIp,
                user=req.user,
                event_id=req.eventId,
                query=req.query,
                page=req.page,
                size=req.size,
                sort_order=req.sortOrder,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"OpenSearch query failed: {exc}",
            )

    # Local standalone mode (OPENSEARCH_ENABLED=false): query indexed EventStore
    start_epoch = None
    end_epoch = None
    if req.startTime:
        try:
            start_epoch = datetime.datetime.fromisoformat(req.startTime.replace("Z", "+00:00")).timestamp()
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid startTime ISO-8601 format")
    if req.endTime:
        try:
            end_epoch = datetime.datetime.fromisoformat(req.endTime.replace("Z", "+00:00")).timestamp()
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid endTime ISO-8601 format")

    q_text = req.query
    host_filter = req.hostname
    src_ip_filter = req.sourceIp
    dst_ip_filter = req.destinationIp
    user_filter = req.user
    sev_filter = req.severity

    if q_text and ":" in q_text:
        remaining = []
        for tok in q_text.split():
            if ":" in tok and not tok.startswith(":"):
                k, v = tok.split(":", 1)
                if k == "source_ip":
                    src_ip_filter = src_ip_filter or v
                elif k == "destination_ip":
                    dst_ip_filter = dst_ip_filter or v
                elif k == "hostname":
                    host_filter = host_filter or v
                elif k == "user":
                    user_filter = user_filter or v
                elif k == "severity":
                    sev_filter = sev_filter or v
                else:
                    remaining.append(tok)
            else:
                remaining.append(tok)
        q_text = " ".join(remaining) if remaining else None

    if req.eventId:
        ev = event_store.get_event_by_id(req.eventId)
        items = [ev] if (ev and (ev.get("orgId") or ev.get("org_id")) == tenant_id) else []
        return {"events": items, "total": len(items), "histogram": [], "backend": "event_store"}

    events, total = event_store.query_events(
        query=q_text,
        severity=sev_filter,
        host=host_filter,
        user=user_filter,
        source_ip=src_ip_filter,
        destination_ip=dst_ip_filter,
        org_id=tenant_id,
        start_epoch=start_epoch,
        end_epoch=end_epoch,
        page=req.page,
        limit=req.size,
    )
    if req.agentId:
        events = [e for e in events if e.get("forwarderId") == req.agentId or e.get("agent_id") == req.agentId]
        total = len(events)

    agg = event_store.get_aggregations(time_window_hours=24, org_id=tenant_id)
    return {"events": events, "total": total, "histogram": agg.get("timeline", []), "backend": "event_store"}
