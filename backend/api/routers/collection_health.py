"""Tenant-scoped collection controls and receiver-side evidence of delivery."""

import datetime as dt

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, require_permission
from backend.database.models import ForwarderModel as Device
from backend.database.models import PendingDetectionModel as Job
from backend.database.models import SourceMonitorModel as Source
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.detection_delivery import MAX_ATTEMPTS, worker_lock
from backend.engine.forwarder_delivery import delivery_lock
from backend.engine.source_monitor import close_gap, key, serialize

router = APIRouter(prefix="/collection-health", tags=["Collection health"])
manage = require_permission("MANAGE_FORWARDERS")


class Change(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    reason: str = Field(min_length=4, max_length=300)


class Expectation(Change):
    source: str = Field(min_length=1, max_length=510)
    minutes: int = Field(strict=True, ge=0, le=10080)


def device(db, tenant, device_id):
    d = db.query(Device).filter_by(org_id=tenant, id=device_id).first()
    if d is None:
        raise HTTPException(404, "Forwarder not found")
    return d


@router.get("")
def health(
    db: Session = Depends(get_db),
    tenant: str = Depends(get_current_tenant_id),
    actor=Depends(manage),
):
    now = dt.datetime.now(dt.timezone.utc)
    fleet = {
        d.id: dict(
            id=d.id,
            hostname=d.hostname,
            status=d.status,
            pending=0,
            blocked=0,
            sources=[],
            paused=bool(d.revoked_at or d.status in ("REVOKED", "SUSPENDED")),
        )
        for d in db.query(Device)
        .filter_by(org_id=tenant)
        .order_by(Device.hostname, Device.id)
    }
    for row in db.query(Source).filter_by(org_id=tenant).order_by(Source.source):
        if row.forwarder_id in fleet:
            fleet[row.forwarder_id]["sources"].append(serialize(row, now))
    for fid, count, blocked in (
        db.query(
            Job.forwarder_id,
            func.count(Job.event_id),
            func.sum(case((Job.attempts >= MAX_ATTEMPTS, 1), else_=0)),
        )
        .filter(Job.org_id == tenant)
        .group_by(Job.forwarder_id)
    ):
        if fid in fleet:
            fleet[fid].update(pending=count - blocked, blocked=blocked)
    for item in fleet.values():
        logs = [s for s in item["sources"] if s["kind"] == "log"]
        item["logState"] = (
            "PAUSED"
            if item["paused"]
            else "GAP"
            if any(s["state"] in ("SILENT", "DELAYED") for s in logs)
            else "WAITING"
            if any(s["state"] == "WAITING" for s in logs)
            else "NO_LOGS"
            if not logs
            else "MONITORED"
            if any(s["expectedMinutes"] for s in logs)
            else "UNMONITORED"
        )
    return {"devices": list(fleet.values()), "asOf": now.isoformat()}


@router.put("/{forwarder_id}/expectation")
def expectation(
    forwarder_id: str,
    request: Expectation,
    db: Session = Depends(get_db),
    tenant: str = Depends(get_current_tenant_id),
    actor=Depends(manage),
):
    name = request.source
    if (
        name in ("HostSnapshot/Telemetry", "Other log sources")
        or not name.isprintable()
        or "*" in name
    ):
        raise HTTPException(422, "Choose an exact log source")
    with delivery_lock:
        d = device(db, tenant, forwarder_id)
        if request.minutes and (d.revoked_at or d.status in ("REVOKED", "SUSPENDED")):
            raise HTTPException(409, "Device is paused")
        now = dt.datetime.now(dt.timezone.utc)
        uid = key(tenant, d.id, name)
        row = db.get(Source, uid)
        if not row:
            if not request.minutes:
                raise HTTPException(404, "Unknown source")
            if (
                db.query(Source).filter_by(org_id=tenant, forwarder_id=d.id).count()
                >= 320
            ):
                raise HTTPException(409, "Source limit reached")
            row = Source(
                id=uid,
                org_id=tenant,
                forwarder_id=d.id,
                source=name,
                received=0,
                expected_minutes=0,
                category="log",
            )
            db.add(row)
        before = row.expected_minutes
        if before != request.minutes:
            row.expected_minutes = request.minutes
            row.configured_at = now
            if not request.minutes:
                close_gap(db, row, "Monitoring disabled by operator", now)
            elif row.active_alert_id and serialize(row, now)["state"] == "HEALTHY":
                close_gap(db, row, "Within updated time window", now)
        log_audit_event(
            db,
            actor.id,
            actor.role,
            "SOURCE_MONITOR_CHANGED",
            "FORWARDER",
            d.id,
            org_id=tenant,
            metadata=dict(
                source=name,
                previousMinutes=before,
                minutes=request.minutes,
                reason=request.reason,
            ),
        )
        return serialize(row, now)


@router.post("/{forwarder_id}/retry")
def retry(
    forwarder_id: str,
    request: Change,
    db: Session = Depends(get_db),
    tenant: str = Depends(get_current_tenant_id),
    actor=Depends(manage),
):
    with worker_lock:
        device(db, tenant, forwarder_id)
        count = (
            db.query(Job)
            .filter(
                Job.org_id == tenant,
                Job.forwarder_id == forwarder_id,
                Job.attempts >= MAX_ATTEMPTS,
            )
            .update(
                {
                    "attempts": 0,
                    "due_at": dt.datetime.now(dt.timezone.utc),
                    "last_error": None,
                },
                synchronize_session=False,
            )
        )
        log_audit_event(
            db,
            actor.id,
            actor.role,
            "DETECTION_RETRY",
            "FORWARDER",
            forwarder_id,
            org_id=tenant,
            metadata={"reason": request.reason, "count": count},
        )
        return {"requeued": count}
