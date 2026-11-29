from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from backend.engine.event_store import event_store
from backend.database.models import UserModel
from backend.api.deps import get_current_user, require_permission, get_current_tenant_id, verify_tenant_access

router = APIRouter(prefix="/events", tags=["Security Events & Logs"])

@router.get("")
def get_events(
    query: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    sourceType: Optional[str] = Query(None),
    host: Optional[str] = Query(None),
    user: Optional[str] = Query(None),
    sourceIp: Optional[str] = Query(None),
    destinationIp: Optional[str] = Query(None),
    timeRange: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    events, total = event_store.query_events(
        query=query,
        severity=severity,
        source=source,
        source_type=sourceType,
        host=host,
        user=user,
        source_ip=sourceIp,
        destination_ip=destinationIp,
        org_id=tenant_id,
        page=page,
        limit=limit,
    )
    return {"events": events, "total": total}


@router.get("/quarantine")
def get_quarantined_events(
    limit: int = Query(100, ge=1, le=500),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Returns malformed or rejected events isolated in the ingestion dead-letter quarantine."""
    items = event_store.get_quarantined_events(org_id=tenant_id, limit=limit)
    return {"quarantined": items, "total": len(items)}

@router.get("/stats")
@router.get("/aggregations")
def get_event_stats(
    timeWindowHours: int = Query(24, ge=1, le=168),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return event_store.get_aggregations(time_window_hours=timeWindowHours, org_id=tenant_id)

@router.post("/ingest")
def ingest_single_event(
    ev: dict,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.detection_engine import detection_engine
    ev["orgId"] = tenant_id
    saved = event_store.add_event(ev)
    detection_engine.process_event(saved)
    return {"status": "success", "event": saved}

@router.get("/{event_id}")
def get_event_by_id(
    event_id: str,
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev = event_store.get_event_by_id(event_id)
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    verify_tenant_access(ev.get("orgId") or ev.get("org_id") or "ORG-CYBERSHARK", tenant_id)
    return ev
