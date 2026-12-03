"""
CyberShark Defense — Watchlists / Reference Sets Router
Supports persistent IOC/asset/user reference sets (`malicious_ips`, `privileged_users`,
`critical_hosts`, `blocked_domains`) with CSV import/export, TTL support, and strict tenant scoping.
"""

import csv
import datetime
import io
import json
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, require_permission, verify_tenant_access
from backend.database.models import UserModel, WatchlistEntryModel, WatchlistModel
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event

router = APIRouter(prefix="/watchlists", tags=["Watchlists & Reference Sets"])


class WatchlistCreateRequest(BaseModel):
    name: str
    category: str = "malicious_ips"  # malicious_ips, privileged_users, critical_hosts, blocked_domains
    description: Optional[str] = ""
    defaultTtlHours: Optional[int] = None


class WatchlistEntryCreateRequest(BaseModel):
    value: str
    severity: str = "high"
    label: Optional[str] = ""
    ttlHours: Optional[int] = None
    metadata: Optional[Dict[str, Any]] = {}


@router.get("")
def list_watchlists(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    lists = db.query(WatchlistModel).filter(WatchlistModel.org_id == tenant_id).order_by(WatchlistModel.created_at.desc()).all()
    out = []
    for wl in lists:
        cnt = db.query(WatchlistEntryModel).filter(WatchlistEntryModel.watchlist_id == wl.id).count()
        out.append(wl.to_dict(entry_count=cnt))
    return out


@router.post("")
def create_watchlist(
    req: WatchlistCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    wl_id = f"WL-{uuid.uuid4().hex[:8].upper()}"
    wl = WatchlistModel(
        id=wl_id,
        org_id=tenant_id,
        name=req.name.strip(),
        category=req.category.strip(),
        description=req.description or "",
        default_ttl_hours=req.defaultTtlHours,
        created_by=current_user.name or current_user.email,
    )
    db.add(wl)
    db.commit()
    db.refresh(wl)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="WATCHLIST_CREATED",
        entity_type="WATCHLIST",
        entity_id=wl_id,
        org_id=tenant_id,
        metadata={"name": wl.name, "category": wl.category},
    )
    return wl.to_dict(entry_count=0)


@router.get("/{watchlist_id}/entries")
def list_watchlist_entries(
    watchlist_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    wl = db.query(WatchlistModel).filter(WatchlistModel.id == watchlist_id).first()
    if not wl:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist not found")
    verify_tenant_access(wl.org_id, tenant_id)
    entries = db.query(WatchlistEntryModel).filter(WatchlistEntryModel.watchlist_id == watchlist_id).all()
    return [e.to_dict() for e in entries]


@router.post("/{watchlist_id}/entries")
def add_watchlist_entry(
    watchlist_id: str,
    req: WatchlistEntryCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    wl = db.query(WatchlistModel).filter(WatchlistModel.id == watchlist_id).first()
    if not wl:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist not found")
    verify_tenant_access(wl.org_id, tenant_id)

    ttl_h = req.ttlHours if req.ttlHours is not None else wl.default_ttl_hours
    expires_at = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=ttl_h)
        if ttl_h and ttl_h > 0
        else None
    )
    entry = WatchlistEntryModel(
        id=f"WLE-{uuid.uuid4().hex[:8].upper()}",
        watchlist_id=watchlist_id,
        org_id=tenant_id,
        value=req.value.strip(),
        severity=req.severity.lower(),
        label=req.label or "",
        metadata_json=json.dumps(req.metadata or {}),
        expires_at=expires_at,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="WATCHLIST_ENTRY_ADDED",
        entity_type="WATCHLIST",
        entity_id=watchlist_id,
        org_id=tenant_id,
        metadata={"entryId": entry.id, "value": entry.value},
    )
    return entry.to_dict()


@router.post("/{watchlist_id}/import-csv")
async def import_watchlist_csv(
    watchlist_id: str,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    wl = db.query(WatchlistModel).filter(WatchlistModel.id == watchlist_id).first()
    if not wl:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist not found")
    verify_tenant_access(wl.org_id, tenant_id)

    raw_bytes = await file.read()
    text = raw_bytes.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    added = 0
    for row in reader:
        val = (row.get("value") or row.get("indicator") or row.get("ip") or row.get("user") or row.get("host") or "").strip()
        if not val:
            continue
        ttl_raw = row.get("ttl_hours") or row.get("ttlHours")
        ttl_h = int(ttl_raw) if ttl_raw and str(ttl_raw).isdigit() else wl.default_ttl_hours
        expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=ttl_h)
            if ttl_h and ttl_h > 0
            else None
        )
        db.add(WatchlistEntryModel(
            id=f"WLE-{uuid.uuid4().hex[:8].upper()}",
            watchlist_id=watchlist_id,
            org_id=tenant_id,
            value=val,
            severity=(row.get("severity") or "high").lower(),
            label=(row.get("label") or "").strip(),
            expires_at=expires_at,
        ))
        added += 1
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="WATCHLIST_CSV_IMPORTED",
        entity_type="WATCHLIST",
        entity_id=watchlist_id,
        org_id=tenant_id,
        metadata={"imported": added},
    )
    return {"watchlistId": watchlist_id, "imported": added}


@router.get("/{watchlist_id}/export-csv")
def export_watchlist_csv(
    watchlist_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    wl = db.query(WatchlistModel).filter(WatchlistModel.id == watchlist_id).first()
    if not wl:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist not found")
    verify_tenant_access(wl.org_id, tenant_id)
    entries = db.query(WatchlistEntryModel).filter(WatchlistEntryModel.watchlist_id == watchlist_id).all()

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["value", "severity", "label", "expires_at"])
    for e in entries:
        writer.writerow([e.value, e.severity, e.label or "", e.expires_at.isoformat() if e.expires_at else ""])
    return Response(
        content=out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={wl.category}_{watchlist_id}.csv"},
    )


@router.delete("/{watchlist_id}")
def delete_watchlist(
    watchlist_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    wl = db.query(WatchlistModel).filter(WatchlistModel.id == watchlist_id).first()
    if not wl:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist not found")
    verify_tenant_access(wl.org_id, tenant_id)
    db.query(WatchlistEntryModel).filter(WatchlistEntryModel.watchlist_id == watchlist_id).delete()
    db.delete(wl)
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="WATCHLIST_DELETED",
        entity_type="WATCHLIST",
        entity_id=watchlist_id,
        org_id=tenant_id,
    )
    return {"deleted": True, "watchlistId": watchlist_id}
