"""Server-side source watermarks. Only newly accepted v2 records count."""

import datetime as dt
import hashlib
import json
import uuid

from backend.database.models import AlertModel, ForwarderModel
from backend.database.models import SourceMonitorModel as Source

UTC = dt.timezone.utc


def utc(t):
    return t.replace(tzinfo=UTC) if t and not t.tzinfo else t


def key(org, device, name):
    return hashlib.sha256(json.dumps([org, device, name]).encode()).hexdigest()


def label(event):
    if (
        event.get("telemetryKind") == "snapshot"
        or event.get("source") == "HostSnapshot/Telemetry"
    ):
        return "HostSnapshot/Telemetry", "snapshot"
    if event.get("logPath"):
        return "File/" + str(event["logPath"])[:500], "log"
    if event.get("journalUnit"):
        return "Linux/journald", "log"
    return str(event.get("source") or "Unclassified")[:500], "log"


def origin(event):
    try:
        value = utc(
            dt.datetime.fromisoformat(
                str(event.get("timestamp")).replace("Z", "+00:00")
            )
        )
        return value.astimezone(UTC)
    except (ValueError, TypeError, OverflowError):
        return None


def observe(db, fwd, documents, now):
    entries = {}
    for event in documents:
        name, kind = label(event)
        entries.setdefault((name, kind), []).append(event)
    if not entries:
        return
    known = {
        s.source: s
        for s in db.query(Source).filter_by(org_id=fwd.org_id, forwarder_id=fwd.id)
    }
    for (name, kind), batch in entries.items():
        # Limit new labels from untrusted input. Configured expectations always keep their own row.
        if name not in known and len(known) >= 256 and kind != "snapshot":
            name = "Other log sources"
        s = known.get(name)
        if not s:
            s = Source(
                id=key(fwd.org_id, fwd.id, name),
                org_id=fwd.org_id,
                forwarder_id=fwd.id,
                source=name,
                category=kind,
                received=0,
                expected_minutes=0,
            )
            db.add(s)
            known[name] = s
        s.last_received = now
        s.received += len(batch)
        times = [
            x
            for event in batch
            if (x := origin(event)) and x <= now + dt.timedelta(minutes=5)
        ]
        if times:
            s.last_origin = max(times + ([utc(s.last_origin)] if s.last_origin else []))
        if s.active_alert_id and state(s, now) == "HEALTHY":
            close_gap(db, s, "Fresh records received", now)


def state(s, now):
    if s.category == "snapshot":
        return "SNAPSHOT"
    if not s.expected_minutes:
        return "OBSERVED"
    cutoff = now - dt.timedelta(minutes=s.expected_minutes)
    if (
        s.configured_at
        and utc(s.configured_at) > cutoff
        and (not s.last_received or utc(s.last_received) < cutoff)
        and not s.active_alert_id
    ):
        return "WAITING"
    if not s.last_received or utc(s.last_received) < cutoff:
        return "SILENT"
    if not s.last_origin or utc(s.last_origin) < cutoff:
        return "DELAYED"
    return "HEALTHY"


def close_gap(db, s, reason, now):
    if not s.active_alert_id:
        return
    alert = (
        db.query(AlertModel).filter_by(id=s.active_alert_id, org_id=s.org_id).first()
    )
    if alert:
        if alert.status == "OPEN":
            alert.status = "RESOLVED"
        alert.description += f" | {reason} at {now.isoformat()}"
    s.active_alert_id = None


def sweep(db, now=None):
    now = now or dt.datetime.now(UTC)
    rows = (
        db.query(Source, ForwarderModel)
        .join(
            ForwarderModel,
            (ForwarderModel.id == Source.forwarder_id)
            & (ForwarderModel.org_id == Source.org_id),
        )
        .filter(Source.expected_minutes > 0)
        .all()
    )
    for s, f in rows:
        if f.revoked_at or f.status in ("REVOKED", "SUSPENDED"):
            close_gap(db, s, "Collection administratively paused", now)
            continue
        status = state(s, now)
        if status not in ("SILENT", "DELAYED") or s.active_alert_id:
            continue
        s.active_alert_id = "GAP-" + uuid.uuid4().hex
        db.add(
            AlertModel(
                id=s.active_alert_id,
                org_id=s.org_id,
                timestamp=now,
                title=f"Log source {status.lower()} · {s.source}"[:256],
                source="Collection health",
                asset_hostname=f.hostname,
                asset_id=f.assigned_asset_id,
                category="Visibility",
                confidence_score=100,
                severity="high",
                status="OPEN",
                evidence_ids="[]",
                description=f"{f.id} | {s.source} | Expected a fresh event within {s.expected_minutes} minutes. "
                f"Last arrival {utc(s.last_received)}. Latest reported event {utc(s.last_origin)}. "
                "Check source activity, access, clock and spool before escalating. This is a coverage alert.",
            )
        )
    db.commit()


def serialize(s, now):
    return dict(
        id=s.id,
        source=s.source,
        kind=s.category,
        expectedMinutes=s.expected_minutes,
        received=s.received,
        state=state(s, now),
        alertId=s.active_alert_id,
        lastReceived=utc(s.last_received).isoformat() if s.last_received else None,
        latestOrigin=utc(s.last_origin).isoformat() if s.last_origin else None,
    )
