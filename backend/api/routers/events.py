from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from backend.config import settings
from backend.engine.event_store import event_store
from backend.infrastructure.opensearch import opensearch_service
from backend.database.models import UserModel
from backend.api.deps import get_current_user, require_permission, get_current_tenant_id, verify_tenant_access

router = APIRouter(prefix="/events", tags=["Security Events & Logs"])

@router.get("")
async def get_events(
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
    if settings.OPENSEARCH_ENABLED:
        import anyio
        try:
            res = await anyio.to_thread.run_sync(
                lambda: opensearch_service.search_logs(
                    org_id=tenant_id,
                    severity=severity,
                    source=source,
                    source_type=sourceType,
                    hostname=host,
                    user=user,
                    source_ip=sourceIp,
                    destination_ip=destinationIp,
                    query=query,
                    page=page,
                    size=limit,
                )
            )
            return {"events": res["events"], "total": res["total"], "backend": "opensearch", "indexPattern": res.get("indexPattern")}
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"OpenSearch event query failed: {exc}")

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
    if settings.OPENSEARCH_ENABLED:
        try:
            agg = opensearch_service.aggregate_logs(org_id=tenant_id, time_window_hours=timeWindowHours)
            agg["eps"] = event_store.get_real_eps()
            return agg
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"OpenSearch stats aggregation failed: {exc}")
    return event_store.get_aggregations(time_window_hours=timeWindowHours, org_id=tenant_id)

@router.post("/ingest")
def ingest_single_event(
    ev: dict,
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.api.routers.ingest import ingest_canonical_events
    res = ingest_canonical_events(
        [ev],
        org_id=tenant_id,
        default_source=ev.get("source") or "EventsAPI",
        default_source_type="AUTHORIZED_API",
        ingest_channel="EVENTS_API",
    )
    if res["rejected"] > 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=(res["errors"] or ["Schema validation failed"])[0])
    saved = res["persistedDocs"][0] if res["persistedDocs"] else event_store.get_event_by_id(ev.get("id", ""))
    if saved and (saved.get("orgId") or saved.get("org_id")) != tenant_id:
        raise HTTPException(409, "Event ID unavailable")
    return {"status": "success", "event": saved}

@router.get("/{event_id}")
def get_event_by_id(
    event_id: str,
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    if settings.OPENSEARCH_ENABLED:
        try:
            res = opensearch_service.search_logs(org_id=tenant_id, event_id=event_id, page=1, size=1)
            if not res["events"]:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
            return res["events"][0]
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"OpenSearch event lookup failed: {exc}")

    ev = event_store.get_event_by_id(event_id)
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    verify_tenant_access(ev.get("orgId") or ev.get("org_id") or "ORG-CYBERSHARK", tenant_id)
    return ev
