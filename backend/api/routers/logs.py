"""
CyberShark Defense AI — High-Speed Log Search Router (/api/v1/logs & /api/v1/logs/search)
"""

import datetime
import time
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from backend.api.deps import get_current_tenant_id, require_permission
from backend.config import settings
from backend.database.models import UserModel
from backend.engine.csql_engine import _compute_facets, _compute_histogram, _normalize_csql_event, csql_engine
from backend.engine.event_store import event_store
from backend.infrastructure.opensearch import opensearch_service

router = APIRouter(prefix="/logs", tags=["Log Search"])


class LogSearchRequest(BaseModel):
    query: Optional[str] = Field(default=None, max_length=512)
    batchId: Optional[str] = None
    startTime: Optional[str] = None
    endTime: Optional[str] = None
    severity: Optional[str] = None
    agentId: Optional[str] = None
    hostname: Optional[str] = None
    sourceIp: Optional[str] = None
    destinationIp: Optional[str] = None
    user: Optional[str] = None
    eventId: Optional[str] = None
    excludeFilters: Optional[List[Dict[str, str]]] = None
    page: int = Field(default=1, ge=1, le=200)
    size: int = Field(default=50, ge=1, le=500)
    sortOrder: str = Field(default="desc")


@router.get("")
def get_logs(
    q: Optional[str] = Query(default=None),
    query: Optional[str] = Query(default=None),
    batch_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    host: Optional[str] = Query(default=None),
    hostname: Optional[str] = Query(default=None),
    user: Optional[str] = Query(default=None),
    sourceIp: Optional[str] = Query(default=None),
    destinationIp: Optional[str] = Query(default=None),
    agentId: Optional[str] = Query(default=None),
    startTime: Optional[str] = Query(default=None),
    endTime: Optional[str] = Query(default=None),
    timeRange: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1, le=200),
    size: int = Query(default=50, ge=1, le=500),
    sortOrder: str = Query(default="desc"),
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Query logs via GET (?q=, ?query=, ?batch_id=) supporting CSQL drilldown links cleanly."""
    raw_q = (q or query or "").strip()
    if raw_q and any(tok in raw_q for tok in ("=", "|", "contains ", "AND ", "OR ")) and ":" not in raw_q.split()[0]:
        csql_q = raw_q if raw_q.lower().startswith("search ") else f"search {raw_q}"
        if batch_id and "batch_id" not in csql_q.lower() and "upload_batch_id" not in csql_q.lower():
            csql_q = f'{csql_q} AND batch_id="{batch_id}"'
        exec_res = csql_engine.execute(csql_q, org_id=tenant_id, time_range=timeRange or "Last 24 Hours")
        all_rows = exec_res.get("results", [])
        offset = (page - 1) * size
        return {
            "events": all_rows[offset : offset + size],
            "total": exec_res.get("total_hits", len(all_rows)),
            "histogram": exec_res.get("timeline", []),
            "facets": exec_res.get("field_facets", {}),
            "took_ms": exec_res.get("took_ms", 0.0),
            "backend": "csql_unified" if exec_res.get("indexer_connected") else "event_store",
            "indexer_connected": exec_res.get("indexer_connected", False),
            "indexer_error": exec_res.get("indexer_error"),
        }

    req = LogSearchRequest(
        query=raw_q or None,
        batchId=batch_id,
        startTime=startTime,
        endTime=endTime,
        severity=severity,
        agentId=agentId,
        hostname=hostname or host,
        sourceIp=sourceIp,
        destinationIp=destinationIp,
        user=user,
        page=page,
        size=size,
        sortOrder=sortOrder,
    )
    return search_logs(req=req, current_user=current_user, tenant_id=tenant_id)


@router.post("/search")
def search_logs(
    req: LogSearchRequest,
    current_user: UserModel = Depends(require_permission("SEARCH")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Search security logs with tenant isolation, include/exclude filters, pagination, facets, and histogram."""
    t0 = time.perf_counter()
    has_live_indexer = bool(settings.WAZUH_INDEXER_URL.strip())
    if settings.OPENSEARCH_ENABLED or has_live_indexer:
        try:
            q_eff = req.query
            if req.batchId:
                batch_clause = f'batch_id="{req.batchId}"'
                csql_res = csql_engine.execute(
                    f"search {batch_clause}" if not q_eff else f'search {batch_clause} AND ({q_eff})',
                    org_id=tenant_id,
                    time_range="All Time",
                )
                items = csql_res["results"]
                offset = (req.page - 1) * req.size
                return {
                    "events": items[offset : offset + req.size],
                    "total": csql_res["total"],
                    "histogram": csql_res["histogram"],
                    "facets": csql_res["facets"],
                    "took_ms": round((time.perf_counter() - t0) * 1000, 2),
                    "indexPattern": csql_res.get("index_pattern"),
                    "backend": "opensearch",
                    "indexer_connected": csql_res.get("indexer_connected", False),
                    "indexer_error": csql_res.get("indexer_error"),
                }

            res = opensearch_service.search_logs(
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
                query=q_eff,
                page=req.page,
                size=req.size,
                sort_order=req.sortOrder,
                include_wazuh=has_live_indexer,
            )
            items = [_normalize_csql_event(e) for e in res["events"]]
            if req.excludeFilters:
                for ef in req.excludeFilters:
                    fk, fv = ef.get("field", ""), ef.get("value", "").lower()
                    if fk and fv:
                        items = [e for e in items if str(e.get(fk, "")).lower() != fv]
            res["events"] = items
            res["facets"] = _compute_facets(items)
            res["took_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            res["indexer_connected"] = True
            res["indexer_error"] = None
            return res
        except Exception as exc:
            return {
                "events": [],
                "total": 0,
                "histogram": [],
                "facets": {},
                "took_ms": round((time.perf_counter() - t0) * 1000, 2),
                "backend": "cybershark_indexer",
                "indexer_connected": False,
                "indexer_error": f"CyberShark Indexer query failed: {exc}",
            }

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
            if ":" in tok and not tok.startswith(":") and not tok.startswith("-"):
                k, v = tok.split(":", 1)
                if k in ("source_ip", "src_ip"):
                    src_ip_filter = src_ip_filter or v
                elif k in ("destination_ip", "dst_ip"):
                    dst_ip_filter = dst_ip_filter or v
                elif k in ("hostname", "host"):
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
        return {
            "events": items,
            "total": len(items),
            "histogram": [],
            "facets": _compute_facets(items),
            "took_ms": round((time.perf_counter() - t0) * 1000, 2),
            "backend": "event_store",
        }

    all_matched, total = event_store.query_events(
        query=q_text,
        severity=sev_filter,
        host=host_filter,
        user=user_filter,
        source_ip=src_ip_filter,
        destination_ip=dst_ip_filter,
        org_id=tenant_id,
        start_epoch=start_epoch,
        end_epoch=end_epoch,
        page=1,
        limit=1000,
    )
    if req.agentId:
        all_matched = [e for e in all_matched if e.get("forwarderId") == req.agentId or e.get("agent_id") == req.agentId]
    if req.batchId:
        all_matched = [
            e for e in all_matched
            if (e.get("upload_batch_id") or e.get("batch_id")) == req.batchId
        ]
    if req.excludeFilters:
        for ef in req.excludeFilters:
            fk, fv = ef.get("field", ""), ef.get("value", "").lower()
            if fk and fv:
                all_matched = [e for e in all_matched if str(e.get(fk, "")).lower() != fv]

    all_matched = [_normalize_csql_event(e) for e in all_matched]
    total = len(all_matched)
    offset = (req.page - 1) * req.size
    paged = all_matched[offset : offset + req.size]

    return {
        "events": paged,
        "total": total,
        "histogram": _compute_histogram(all_matched),
        "facets": _compute_facets(all_matched),
        "took_ms": round((time.perf_counter() - t0) * 1000, 2),
        "backend": "event_store",
        "indexer_connected": False,
        "indexer_error": "CyberShark Indexer disabled; queried local EventStore",
    }
