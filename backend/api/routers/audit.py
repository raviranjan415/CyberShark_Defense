import csv
import io
import json
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, require_permission
from backend.database.models import AuditEntryModel, UserModel
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event, verify_audit_chain

router = APIRouter(prefix="/audit", tags=["Audit & Cryptographic Verification"])


def _query_filtered_audit(
    db: Session,
    tenant_id: str,
    *,
    action: Optional[str] = None,
    actor: Optional[str] = None,
    status_filter: Optional[str] = None,
    q: Optional[str] = None,
    limit: Optional[int] = None,
    offset: int = 0,
):
    query = db.query(AuditEntryModel).filter(AuditEntryModel.org_id == tenant_id)
    if action:
        query = query.filter(AuditEntryModel.action == action.strip().upper())
    if actor:
        query = query.filter(AuditEntryModel.actor.ilike(f"%{actor.strip()}%"))
    if status_filter:
        query = query.filter(AuditEntryModel.status == status_filter.strip().upper())
    ordered = query.order_by(
        AuditEntryModel.chain_seq.is_(None).asc(),
        AuditEntryModel.chain_seq.desc(),
        AuditEntryModel.timestamp.desc(),
    )
    has_q = bool(q and q.strip())
    if not has_q:
        if offset > 0:
            ordered = ordered.offset(offset)
        if limit is not None and limit > 0:
            ordered = ordered.limit(limit)
        return [e.to_dict() for e in ordered.all()]

    items = [e.to_dict() for e in ordered.all()]
    needle = q.strip().lower()
    items = [
        item
        for item in items
        if needle in item.get("actor", "").lower()
        or needle in item.get("action", "").lower()
        or needle in item.get("entityId", "").lower()
        or needle in item.get("evidenceId", "").lower()
        or needle in item.get("traceId", "").lower()
        or needle in item.get("reason", "").lower()
        or needle in item.get("hashSha256", "").lower()
        or needle in json.dumps(item.get("metadata", {})).lower()
    ]
    if offset > 0:
        items = items[offset:]
    if limit is not None and limit > 0:
        items = items[:limit]
    return items


@router.get("")
def get_audit_entries(
    action: Optional[str] = None,
    actor: Optional[str] = None,
    status: Optional[str] = None,
    q: Optional[str] = None,
    limit: Optional[int] = Query(default=None, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return _query_filtered_audit(
        db,
        tenant_id,
        action=action,
        actor=actor,
        status_filter=status,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/export")
def export_audit_entries(
    format: str = Query(default="json"),
    action: Optional[str] = None,
    actor: Optional[str] = None,
    status: Optional[str] = None,
    q: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Export filtered audit entries as JSON or CSV and record an audited export event."""
    items = _query_filtered_audit(
        db, tenant_id, action=action, actor=actor, status_filter=status, q=q
    )
    fmt = (format or "json").strip().lower()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="AUDIT_LEDGER_EXPORTED",
        entity_type="AUDIT_LEDGER",
        entity_id=tenant_id,
        status="SUCCESS",
        org_id=tenant_id,
        metadata={"format": fmt, "exportedCount": len(items), "reason": "Authorized audit ledger export"},
    )
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "id", "chainSeq", "timestamp", "actor", "actorRole", "action",
            "entityType", "entityId", "evidenceId", "status", "traceId", "reason", "hashSha256",
        ])
        for row in items:
            writer.writerow([
                row.get("id", ""),
                row.get("chainSeq", ""),
                row.get("timestamp", ""),
                row.get("actor", ""),
                row.get("actorRole", ""),
                row.get("action", ""),
                row.get("entityType", ""),
                row.get("entityId", ""),
                row.get("evidenceId", ""),
                row.get("status", ""),
                row.get("traceId", ""),
                row.get("reason", ""),
                row.get("hashSha256", ""),
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=cybershark-audit-{tenant_id}.csv"},
        )
    return Response(
        content=json.dumps(items, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=cybershark-audit-{tenant_id}.json"},
    )


@router.get("/verify")
def verify_audit_log_chain(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Verify cryptographic SHA-256 hash chain across all tenant audit entries."""
    return verify_audit_chain(db, tenant_id)
