from typing import Optional
from fastapi import APIRouter, HTTPException, status, Query
from backend.engine.event_store import event_store

router = APIRouter(prefix="/events", tags=["Security Events & Logs"])

@router.get("")
def get_events(
    query: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    host: Optional[str] = Query(None),
    user: Optional[str] = Query(None),
    sourceIp: Optional[str] = Query(None),
    destinationIp: Optional[str] = Query(None),
    timeRange: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
):
    events, total = event_store.query_events(
        query=query,
        severity=severity,
        source=source,
        host=host,
        user=user,
        source_ip=sourceIp,
        destination_ip=destinationIp,
        page=page,
        limit=limit,
    )
    return {"events": events, "total": total}

@router.get("/stats")
@router.get("/aggregations")
def get_event_stats(timeWindowHours: int = Query(24, ge=1, le=168)):
    return event_store.get_aggregations(time_window_hours=timeWindowHours)

@router.post("/ingest")
def ingest_single_event(ev: dict):
    saved = event_store.add_event(ev)
    return {"status": "success", "event": saved}

@router.get("/{event_id}")
def get_event_by_id(event_id: str):
    ev = event_store.get_event_by_id(event_id)
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return ev
