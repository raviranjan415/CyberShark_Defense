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

from backend.database.session import get_db
from backend.database.models import ApiKeyModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id
from backend.engine.event_store import event_store
from backend.engine.detection_engine import detection_engine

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
