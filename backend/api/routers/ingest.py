"""
CyberShark Defense AI — HTTP Event Collector (HEC) & RFC 5424/3164 Syslog Ingestion Router
"""

import datetime
import hashlib
import re
import uuid
from typing import Any, Dict, List, Optional, Union
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database.session import get_db
from backend.database.models import ApiKeyModel, UserModel, ForwarderModel
from backend.api.deps import get_current_user, get_current_tenant_id
from backend.engine.event_store import event_store
from backend.engine.detection_engine import detection_engine
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.redis import redis_service

router = APIRouter(prefix="/ingest", tags=["HEC & Syslog Ingestion"])

SYSLOG_SEV_MAP = {
    0: "critical",  # Emergency
    1: "critical",  # Alert
    2: "critical",  # Critical
    3: "high",      # Error
    4: "medium",    # Warning
    5: "low",       # Notice
    6: "info",      # Informational
    7: "info",      # Debug
}


class HECBatchRequest(BaseModel):
    events: List[Dict[str, Any]]
    source: Optional[str] = "HEC"


class SyslogIngestRequest(BaseModel):
    lines: List[str]
    sourceIp: Optional[str] = None


def _authenticate_ingest_caller(
    db: Session,
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> str:
    """Validates either a scoped ApiKeyModel (`INGEST_EVENTS`) or an authenticated User JWT. Returns org_id."""
    raw_key = x_api_key
    if not raw_key and authorization and authorization.startswith("Bearer "):
        token = authorization.replace("Bearer ", "").strip()
        if token.startswith("csds_key_"):
            raw_key = token
        else:
            from fastapi.security import HTTPAuthorizationCredentials
            user = get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token), db)
            return getattr(user, "org_id", "ORG-CYBERSHARK") or "ORG-CYBERSHARK"

    if not raw_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing API key or Bearer token")

    key_hash = hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()
    api_key = db.query(ApiKeyModel).filter(ApiKeyModel.key_hash == key_hash).first()
    if not api_key or api_key.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key")

    if api_key.expires_at:
        exp = api_key.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=datetime.timezone.utc)
        if exp < datetime.datetime.now(datetime.timezone.utc):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key expired")

    import json
    scopes = json.loads(api_key.scopes or "[]")
    if "INGEST_EVENTS" not in scopes and "*" not in scopes:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="API key lacks INGEST_EVENTS scope")

    api_key.last_used_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    return api_key.org_id


def parse_syslog_line(line: str, fallback_ip: Optional[str] = None) -> Dict[str, Any]:
    """Parses RFC 5424 or RFC 3164 syslog line into normalized CyberShark event dict."""
    raw = line.strip()
    pri = 14
    rest = raw
    pri_match = re.match(r"^<(\d{1,3})>(.*)$", raw)
    if pri_match:
        pri = int(pri_match.group(1))
        rest = pri_match.group(2).strip()

    severity = SYSLOG_SEV_MAP.get(pri % 8, "info")
    facility = pri // 8

    # RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
    rfc5424 = re.match(
        r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$",
        rest,
    )
    if rfc5424:
        ts, host, app, _proc, _msgid, msg = (
            rfc5424.group(2),
            rfc5424.group(3),
            rfc5424.group(4),
            rfc5424.group(5),
            rfc5424.group(6),
            rfc5424.group(7),
        )
        return {
            "id": f"EVT-SYS-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": ts if ts != "-" else datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "host": host if host != "-" else "syslog-host",
            "source": f"Syslog/{app}" if app != "-" else "Syslog",
            "eventType": f"Syslog Facility {facility}",
            "severity": severity,
            "sourceIp": fallback_ip or "0.0.0.0",
            "rawLog": raw,
            "message": msg,
        }

    # RFC 3164 fallback: Mon DD HH:MM:SS HOST TAG: MSG
    rfc3164 = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$", rest)
    if rfc3164:
        host, tag, msg = rfc3164.group(2), rfc3164.group(3), rfc3164.group(4)
        return {
            "id": f"EVT-SYS-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "host": host,
            "source": f"Syslog/{tag}",
            "eventType": f"Syslog/{tag}",
            "severity": severity,
            "sourceIp": fallback_ip or "0.0.0.0",
            "rawLog": raw,
            "message": msg,
        }

    return {
        "id": f"EVT-SYS-{uuid.uuid4().hex[:8].upper()}",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "host": "syslog-unknown",
        "source": "Syslog",
        "eventType": "Syslog Message",
        "severity": severity,
        "sourceIp": fallback_ip or "0.0.0.0",
        "rawLog": raw,
    }


@router.post("/hec")
def ingest_hec_batch(
    req: HECBatchRequest,
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
):
    org_id = _authenticate_ingest_caller(db, x_api_key, authorization)
    normalized_events = []
    for ev in req.events:
        ev_copy = dict(ev)
        ev_copy["orgId"] = org_id
        ev_copy.setdefault("source", req.source or "HEC")
        saved = event_store.add_event(ev_copy)
        detection_engine.process_event(saved)
        normalized_events.append(saved["id"])

    return {
        "status": "success",
        "orgId": org_id,
        "ingested": len(normalized_events),
        "eventIds": normalized_events,
    }


@router.post("/syslog")
def ingest_syslog_lines(
    req: SyslogIngestRequest,
    request: Request,
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
):
    org_id = _authenticate_ingest_caller(db, x_api_key, authorization)
    client_ip = req.sourceIp or (request.client.host if request.client else "127.0.0.1")
    ingested_ids = []
    for line in req.lines:
        if not line.strip():
            continue
        parsed = parse_syslog_line(line, fallback_ip=client_ip)
        parsed["orgId"] = org_id
        saved = event_store.add_event(parsed)
        detection_engine.process_event(saved)
        ingested_ids.append(saved["id"])

    return {
        "status": "success",
        "orgId": org_id,
        "parsedCount": len(ingested_ids),
        "eventIds": ingested_ids,
    }


def _authenticate_ingest_or_agent(
    db: Session,
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> tuple[str, Optional[ForwarderModel]]:
    """Authenticate either an enrolled ForwarderModel Bearer token or API key/JWT."""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.replace("Bearer ", "").strip()
        if token.startswith("FWD_SEC_"):
            tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            fwd = db.query(ForwarderModel).filter(ForwarderModel.auth_token_hash == tok_hash).first()
            if not fwd:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent authentication token")
            if fwd.status == "REVOKED" or fwd.revoked_at is not None:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent enrollment revoked")
            return fwd.org_id, fwd
    return _authenticate_ingest_caller(db, x_api_key, authorization), None


@router.post("")
def ingest_normalized_events(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
):
    """
    Phase 1 Unified Ingestion Endpoint (`POST /api/v1/ingest`).
    Supports single event, list of events, or `{"events": [...]}` batches.
    Enforces auth, rate limits, schema validation, deduplication, and OpenSearch + EventStore indexing.
    """
    org_id, fwd = _authenticate_ingest_or_agent(db, x_api_key, authorization)

    if not redis_service.check_rate_limit(f"{org_id}:{fwd.id if fwd else 'api'}"):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Ingestion rate limit exceeded")

    if isinstance(payload, list):
        raw_events = payload
    elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
        raw_events = payload["events"]
    elif isinstance(payload, dict):
        raw_events = [payload]
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid ingestion payload")

    if len(raw_events) > settings.MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Batch size {len(raw_events)} exceeds limit of {settings.MAX_BATCH_SIZE}",
        )

    accepted_docs: List[Dict[str, Any]] = []
    rejected_count = 0
    duplicate_count = 0
    errors: List[str] = []

    for raw_ev in raw_events:
        # Map ECS raw_message -> rawLog for unified schema validation
        if isinstance(raw_ev, dict) and "rawLog" not in raw_ev and raw_ev.get("raw_message"):
            raw_ev["rawLog"] = raw_ev["raw_message"]

        ok, err_reason = event_store.validate_event_schema(raw_ev)
        if not ok:
            event_store.quarantine_event(raw_ev, err_reason or "Invalid schema", org_id=org_id)
            rejected_count += 1
            errors.append(err_reason or "Invalid schema")
            continue

        ev_id = raw_ev.get("event_id") or raw_ev.get("id") or f"EVT-{uuid.uuid4().hex[:10].upper()}"
        if event_store.get_event_by_id(ev_id) is not None or redis_service.is_duplicate_event(org_id, ev_id):
            duplicate_count += 1
            continue

        ts = raw_ev.get("@timestamp") or raw_ev.get("timestamp") or (datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z")
        hostname = raw_ev.get("hostname") or raw_ev.get("host") or (fwd.hostname if fwd else "unknown")
        os_type = raw_ev.get("os_type") or (fwd.os_type if fwd else "unknown")
        agent_id = raw_ev.get("agent_id") or raw_ev.get("forwarderId") or (fwd.id if fwd else None)
        raw_msg = raw_ev.get("raw_message") or raw_ev.get("rawLog") or raw_ev.get("message") or ""

        ecs_doc = {
            "event_id": ev_id,
            "id": ev_id,
            "@timestamp": ts,
            "timestamp": ts,
            "ingestion_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "org_id": org_id,
            "orgId": org_id,
            "agent_id": agent_id,
            "forwarderId": agent_id,
            "hostname": hostname,
            "host": hostname,
            "os_type": os_type,
            "source_type": raw_ev.get("sourceType") or ("ENDPOINT_FORWARDER" if fwd else "AUTHORIZED_API"),
            "sourceType": raw_ev.get("sourceType") or ("ENDPOINT_FORWARDER" if fwd else "AUTHORIZED_API"),
            "source": raw_ev.get("source") or ("FluentBit/Agent" if fwd else "IngestAPI"),
            "event_type": raw_ev.get("event_type") or raw_ev.get("eventType") or "security_event",
            "eventType": raw_ev.get("eventType") or raw_ev.get("event_type") or "security_event",
            "source_ip": raw_ev.get("source_ip") or raw_ev.get("sourceIp"),
            "sourceIp": raw_ev.get("source_ip") or raw_ev.get("sourceIp"),
            "destination_ip": raw_ev.get("destination_ip") or raw_ev.get("destinationIp"),
            "destinationIp": raw_ev.get("destination_ip") or raw_ev.get("destinationIp"),
            "user": raw_ev.get("user"),
            "process_name": raw_ev.get("process_name") or raw_ev.get("processName"),
            "severity": str(raw_ev.get("severity") or "info").lower(),
            "raw_message": raw_msg,
            "rawLog": raw_msg,
        }
        accepted_docs.append(ecs_doc)

    failed_count = 0
    accepted_ids: List[str] = []

    if accepted_docs:
        if settings.OPENSEARCH_ENABLED:
            try:
                indexed_ok, bulk_errors = opensearch_service.bulk_index_events(accepted_docs)
                failed_ids = set()
                for err in bulk_errors:
                    op_err = err.get("index", {})
                    if op_err.get("_id"):
                        failed_ids.add(op_err["_id"])
                    errors.append(str(op_err.get("error", err)))
                failed_count = len(failed_ids)
                docs_to_store = [d for d in accepted_docs if d["event_id"] not in failed_ids]
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"OpenSearch indexing failed: {exc}",
                )
        else:
            docs_to_store = accepted_docs

        for doc in docs_to_store:
            saved = event_store.add_event(doc)
            detection_engine.process_event(saved)
            accepted_ids.append(saved["id"])

        if fwd and accepted_ids:
            fwd.events_delivered = (fwd.events_delivered or 0) + len(accepted_ids)
            fwd.last_event_time = datetime.datetime.now(datetime.timezone.utc)
            fwd.last_heartbeat = datetime.datetime.now(datetime.timezone.utc)
            if fwd.status in ("ENROLLED", "CONNECTING", "DISCONNECTED", "ACTIVE"):
                fwd.status = "CONNECTED"
            db.commit()

    return {
        "status": "partial_failure" if failed_count > 0 else "success",
        "orgId": org_id,
        "accepted": len(accepted_ids),
        "rejected": rejected_count,
        "duplicate": duplicate_count,
        "failed": failed_count,
        "acceptedIds": accepted_ids,
        "errors": errors[:20],
    }
