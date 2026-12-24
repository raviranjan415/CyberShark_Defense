"""
CyberShark Defense AI — Unified Ingestion Router
Supports Forwarder/HEC/Syslog ingestion, Interactive File Upload (Preview + Commit),
Dead-Letter Queue (cybershark-dlq-*) inspection/retry, and Regex/Grok/JSON Parser Testing.
"""

import datetime
import hashlib
import json
import logging
import uuid
from typing import Any, Dict, List, Optional, Union
from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Request, UploadFile, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, require_permission
from backend.config import settings
from backend.database.models import ApiKeyModel, CustomParserModel, ForwarderModel, UploadBatchModel, UserModel
from backend.database.session import SessionLocal, get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.detection_engine import detection_engine
from backend.engine.event_store import event_store
from backend.engine.normalizer import (
    extract_upload_records,
    load_active_watchlists_and_assets,
    normalize_event,
    parse_syslog_message,
    test_custom_parser,
)
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.redis import redis_service

logger = logging.getLogger("cybershark.ingest")
router = APIRouter(prefix="/ingest", tags=["HEC, Syslog & File Upload Ingestion"])


class HECBatchRequest(BaseModel):
    events: List[Dict[str, Any]]
    source: Optional[str] = "HEC"


class SyslogIngestRequest(BaseModel):
    lines: List[str]
    sourceIp: Optional[str] = None


class ParserTestRequest(BaseModel):
    parserType: str = "REGEX"  # REGEX, GROK, JSON
    pattern: str
    sampleLogs: List[str]


class ParserSaveRequest(BaseModel):
    name: str
    sourcetype: str
    parserType: str = "REGEX"
    pattern: str
    sampleLog: Optional[str] = ""


class UploadTextCommitRequest(BaseModel):
    filename: str = "upload.log"
    content: str
    fileFormat: Optional[str] = None
    sourcetype: str = "UPLOADED_FILE"
    sourceName: str = "Manual Upload"
    targetIndex: str = "cybershark-logs"


class DLQRetryRequest(BaseModel):
    raw_event: Optional[str] = None
    raw_message: Optional[str] = None
    source_type: Optional[str] = None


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
            require_permission("MANAGE_CONNECTORS")(user)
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

    scopes = json.loads(api_key.scopes or "[]")
    if "INGEST_EVENTS" not in scopes and "*" not in scopes:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="API key lacks INGEST_EVENTS scope")

    api_key.last_used_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    return api_key.org_id


def parse_syslog_line(line: str, fallback_ip: Optional[str] = None) -> Dict[str, Any]:
    """Compatibility wrapper over central OCSF/CIM syslog/CEF/LEEF parser."""
    parsed = parse_syslog_message(line, fallback_ip=fallback_ip)
    if parsed.get("_parse_error"):
        return parsed
    parsed.setdefault("id", f"EVT-SYS-{uuid.uuid4().hex[:8].upper()}")
    return parsed


def build_canonical_envelope(
    raw_ev: Dict[str, Any],
    *,
    org_id: str,
    default_source: str = "IngestAPI",
    default_source_type: str = "AUTHORIZED_API",
    default_hostname: str = "unknown",
    default_os_type: str = "unknown",
    default_agent_id: Optional[str] = None,
    device_id: Optional[str] = None,
    ingest_channel: Optional[str] = None,
) -> Dict[str, Any]:
    return normalize_event(
        raw_ev,
        org_id=org_id,
        default_source=default_source,
        default_source_type=default_source_type,
        default_hostname=default_hostname,
        default_os_type=default_os_type,
        default_agent_id=default_agent_id,
        device_id=device_id,
        ingest_channel=ingest_channel,
    )


def ingest_canonical_events(
    raw_events: List[Any],
    *,
    org_id: str,
    default_source: str = "IngestAPI",
    default_source_type: str = "AUTHORIZED_API",
    default_hostname: str = "unknown",
    default_os_type: str = "unknown",
    default_agent_id: Optional[str] = None,
    device_id: Optional[str] = None,
    ingest_channel: Optional[str] = None,
    upload_batch_id: Optional[str] = None,
    target_index_prefix: str = "cybershark-logs",
    db: Optional[Session] = None,
    strict_forwarder: bool = False,
) -> Dict[str, Any]:
    """
    Canonical SIEM ingestion pipeline shared by Upload, Syslog, HEC, Connectors, and Forwarders:
    1) Load active Watchlists & Asset criticality
    2) Normalize into OCSF/CIM/ASIM schema (`normalizer.normalize_event`)
    3) Quarantine invalid/unparseable events (`parsed_ok=False`) into `cybershark-dlq-*` & EventStore DLQ
    4) Short-window dedup check via Redis
    5) Bulk index into daily OpenSearch `cybershark-logs-YYYY.MM.DD` (loud 503 on failure)
    6) Publish to Redis Stream `cybershark:stream:events` + EventStore WS hook + central DetectionEngine
    """
    own_db = False
    if db is None:
        db = SessionLocal()
        own_db = True

    try:
        active_watchlists, asset_crit_map = load_active_watchlists_and_assets(db, org_id)
    finally:
        if own_db:
            db.close()

    accepted_docs: List[Dict[str, Any]] = []
    dlq_docs: List[Dict[str, Any]] = []
    rejected_count = 0
    duplicate_count = 0
    duplicate_ids = []
    rejected_ids = []
    errors: List[str] = []

    for raw_ev in raw_events:
        if isinstance(raw_ev, dict) and "rawLog" not in raw_ev and raw_ev.get("raw_message"):
            raw_ev["rawLog"] = raw_ev["raw_message"]

        doc = normalize_event(
            raw_ev,
            org_id=org_id,
            default_source=default_source,
            default_source_type=default_source_type,
            default_hostname=default_hostname,
            default_os_type=default_os_type,
            default_agent_id=default_agent_id,
            device_id=device_id,
            ingest_channel=ingest_channel,
            upload_batch_id=upload_batch_id,
            active_watchlists=active_watchlists,
            asset_criticality_map=asset_crit_map,
        )

        if strict_forwarder and isinstance(raw_ev, dict):
            doc["sourceEventId"] = raw_ev.get("sourceEventId")
            doc["deliveryDigest"] = raw_ev.get("deliveryDigest")
            doc["telemetryKind"] = raw_ev.get("telemetryKind")
            doc["journalUnit"] = raw_ev.get("journalUnit")
            doc["logPath"] = raw_ev.get("logPath")
            doc["collectorSourceType"] = doc.get("source_type")
            doc["source_type"] = doc["sourceType"] = "ENDPOINT_FORWARDER"
            doc["agent_id"] = doc["forwarderId"] = default_agent_id
        if not doc.get("parsed_ok"):
            reason = doc.get("parse_error") or "Invalid schema or parse error"
            dlq_rec = event_store.quarantine_event(raw_ev, reason, org_id=org_id, dlq_id=doc["event_id"])
            dlq_docs.append({**doc, **dlq_rec})
            rejected_count += 1
            rejected_ids.append(doc["event_id"])
            errors.append(reason)
            continue

        ev_id = doc.get("event_id")
        if ev_id and (
            event_store.get_event_by_id(str(ev_id)) is not None
            or (not strict_forwarder and redis_service.is_duplicate_event(org_id, str(ev_id)))
        ):
            duplicate_count += 1
            duplicate_ids.append(ev_id)
            continue

        if not strict_forwarder and settings.DEDUP_WINDOW_SECONDS > 0 and redis_service.is_duplicate_content_hash(
            org_id, doc.get("dedup_hash", ""), ttl_seconds=settings.DEDUP_WINDOW_SECONDS
        ):
            doc["dedup_flagged"] = True
            duplicate_count += 1
            continue

        accepted_docs.append(doc)

    failed_count = 0
    accepted_ids: List[str] = []
    docs_to_store: List[Dict[str, Any]] = []

    if dlq_docs and settings.OPENSEARCH_ENABLED:
        try:
            opensearch_service.bulk_index_dlq(dlq_docs)
        except Exception as exc:
            logger.error("DLQ OpenSearch indexing failed: %s", exc)

    if accepted_docs:
        if settings.OPENSEARCH_ENABLED or settings.WAZUH_INDEXER_URL.strip():
            try:
                if (target_index_prefix or "").startswith("cybershark-uploads") or ingest_channel == "FILE_UPLOAD":
                    _indexed_ok, bulk_errors = opensearch_service.bulk_index_uploads(accepted_docs)
                else:
                    _indexed_ok, bulk_errors = opensearch_service.bulk_index_events(accepted_docs)
                failed_ids = set()
                for err in bulk_errors:
                    op_err = err.get("index", {})
                    if op_err.get("_id"):
                        failed_ids.add(op_err["_id"])
                    errors.append(str(op_err.get("error", err)))
                if strict_forwarder and (_indexed_ok + len(failed_ids) != len(accepted_docs)):
                    raise RuntimeError("Indexer returned an incomplete item acknowledgement")
                failed_count = len(failed_ids)
                docs_to_store = [d for d in accepted_docs if d["event_id"] not in failed_ids]
            except Exception as exc:
                logger.error("Canonical ingest OpenSearch failure (NO fallback write): %s", exc, exc_info=True)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"OpenSearch indexing failed: {exc}",
                )
        else:
            docs_to_store = accepted_docs

        if settings.REDIS_ENABLED:
            for doc in docs_to_store:
                redis_service.publish_stream_event(redis_service.STREAM_EVENTS, doc)
        stored_docs = event_store.add_events_batch(docs_to_store) if len(docs_to_store) > 1 else [event_store.add_event(docs_to_store[0])]
        for saved in stored_docs:
            if not strict_forwarder:
                detection_engine.process_event(saved)
            accepted_ids.append(saved["id"])

    return {
        "accepted": len(accepted_ids),
        "rejected": rejected_count,
        "dlq": len(dlq_docs),
        "duplicate": duplicate_count,
        "failed": failed_count,
        "acceptedIds": accepted_ids,
        "duplicateIds": duplicate_ids,
        "rejectedIds": rejected_ids,
        "persistedDocs": docs_to_store,
        "errors": errors[:20],
    }


@router.post("/upload/preview")
async def preview_uploaded_file(
    request: Request,
    file: Optional[UploadFile] = File(None),
    filename: Optional[str] = Form(None),
    sourcetype: Optional[str] = Form("UPLOADED_FILE"),
    source_name: Optional[str] = Form("Manual Upload"),
    target_index: Optional[str] = Form("cybershark-uploads"),
    file_format: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Live File Upload Preview (Splunk Add Data Parity): returns first 20 normalized rows + field discovery."""
    if file is not None:
        raw_bytes = await file.read()
        fname = file.filename or filename or "upload.log"
    else:
        body = await request.json()
        fname = body.get("filename") or "upload.log"
        raw_bytes = str(body.get("content") or "").encode("utf-8")
        sourcetype = body.get("sourcetype") or sourcetype
        source_name = body.get("sourceName") or body.get("source_name") or source_name
        target_index = body.get("targetIndex") or body.get("target_index") or target_index
        file_format = body.get("fileFormat") or body.get("file_format") or file_format

    fmt, records = extract_upload_records(fname, raw_bytes, file_format=file_format)
    active_watchlists, asset_crit_map = load_active_watchlists_and_assets(db, tenant_id)
    preview_docs = [
        normalize_event(
            r,
            org_id=tenant_id,
            default_source=source_name or "Manual Upload",
            default_source_type=sourcetype or "UPLOADED_FILE",
            ingest_channel="FILE_UPLOAD",
            active_watchlists=active_watchlists,
            asset_criticality_map=asset_crit_map,
        )
        for r in records[:20]
    ]
    extracted_fields = sorted({
        k for doc in preview_docs for k, v in doc.items()
        if v not in (None, "", []) and k not in ("raw_event", "rawLog", "raw_message")
    })
    return {
        "filename": fname,
        "detectedFormat": fmt,
        "detectedTimestampField": "timestamp",
        "sourcetype": sourcetype,
        "sourceName": source_name,
        "targetIndex": target_index,
        "totalRowsDetected": len(records),
        "parseErrorsCount": sum(1 for d in preview_docs if not d.get("parsed_ok")),
        "extractedFields": extracted_fields,
        "previewRows": preview_docs,
    }


@router.post("/upload/commit")
async def commit_uploaded_file(
    request: Request,
    file: Optional[UploadFile] = File(None),
    filename: Optional[str] = Form(None),
    sourcetype: Optional[str] = Form("UPLOADED_FILE"),
    source_name: Optional[str] = Form("Manual Upload"),
    target_index: Optional[str] = Form("cybershark-uploads"),
    file_format: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Commit uploaded file into canonical Normalizer -> OpenSearch (`cybershark-uploads-*`) -> Redis -> Detection pipeline."""
    if file is not None:
        raw_bytes = await file.read()
        fname = file.filename or filename or "upload.log"
    else:
        body = await request.json()
        fname = body.get("filename") or "upload.log"
        raw_bytes = str(body.get("content") or "").encode("utf-8")
        sourcetype = body.get("sourcetype") or sourcetype
        source_name = body.get("sourceName") or body.get("source_name") or source_name
        target_index = body.get("targetIndex") or body.get("target_index") or target_index
        file_format = body.get("fileFormat") or body.get("file_format") or file_format

    fmt, records = extract_upload_records(fname, raw_bytes, file_format=file_format)
    batch_id = f"UPL-{uuid.uuid4().hex[:10].upper()}"

    target_index_resolved = target_index or "cybershark-uploads"
    res = ingest_canonical_events(
        records,
        org_id=tenant_id,
        default_source=source_name or "Manual Upload",
        default_source_type=sourcetype or "UPLOADED_FILE",
        ingest_channel="FILE_UPLOAD",
        upload_batch_id=batch_id,
        target_index_prefix=target_index_resolved,
        db=db,
    )

    batch_row = UploadBatchModel(
        id=batch_id,
        org_id=tenant_id,
        uploaded_by=current_user.name or current_user.email,
        filename=fname,
        file_format=fmt,
        sourcetype=sourcetype or "UPLOADED_FILE",
        source_name=source_name or "Manual Upload",
        target_index=target_index_resolved,
        total_rows=len(records),
        ingested_count=res["accepted"],
        dlq_count=res["dlq"],
        failed_count=res["rejected"] + res["failed"],
        status="COMPLETED_WITH_DLQ" if res["dlq"] > 0 else "COMPLETED",
    )
    db.add(batch_row)
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="FILE_UPLOAD_INGESTED",
        entity_type="UPLOAD_BATCH",
        entity_id=batch_id,
        org_id=tenant_id,
        metadata={"filename": fname, "ingested": res["accepted"], "dlq": res["dlq"], "format": fmt},
    )

    return {
        "success": True,
        "upload_batch_id": batch_id,
        "ingested_count": res["accepted"],
        "dlq_count": res["dlq"],
        "failed_count": res["rejected"] + res["failed"],
        "duplicate_count": res["duplicate"],
        "acceptedIds": res["acceptedIds"],
        "errors": res["errors"],
        "searchQuery": f'upload_batch_id="{batch_id}"',
    }


@router.get("/dlq")
def list_dead_letter_queue(
    limit: int = 100,
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    if settings.OPENSEARCH_ENABLED:
        try:
            res = opensearch_service.search_dlq(org_id=tenant_id, limit=limit)
            return {"items": res["items"], "total": res["total"], "backend": "opensearch"}
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"OpenSearch DLQ query failed: {exc}")
    items = event_store.get_quarantined_events(org_id=tenant_id, limit=limit)
    return {"items": items, "total": len(items), "backend": "event_store"}


@router.post("/dlq/{event_id}/retry")
def retry_dlq_event(
    event_id: str,
    req: DLQRetryRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    raw_text = req.raw_event or req.raw_message
    if not raw_text:
        if settings.OPENSEARCH_ENABLED:
            dlq_hits = opensearch_service.search_dlq(org_id=tenant_id, limit=200).get("items", [])
            found = next((x for x in dlq_hits if x.get("event_id") == event_id), None)
        else:
            dlq_hits = event_store.get_quarantined_events(org_id=tenant_id, limit=200)
            found = next((x for x in dlq_hits if x.get("event_id") == event_id or x.get("id") == event_id), None)
        if not found:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="DLQ record not found")
        raw_text = str(found.get("raw_event") or "")

    parsed = parse_syslog_message(raw_text)
    parsed["event_id"] = f"EVT-RTR-{uuid.uuid4().hex[:8].upper()}"
    res = ingest_canonical_events(
        [parsed],
        org_id=tenant_id,
        default_source="DLQReplay",
        default_source_type=req.source_type or "DLQ_RETRY",
        ingest_channel="DLQ_RETRY",
        db=db,
    )
    if res["accepted"] > 0:
        event_store.remove_quarantined_event(event_id, org_id=tenant_id)
        if settings.OPENSEARCH_ENABLED:
            try:
                opensearch_service.delete_dlq_doc(event_id)
            except Exception:
                pass
    return {"retried": res["accepted"] > 0, "accepted": res["accepted"], "acceptedIds": res["acceptedIds"]}


@router.post("/parser/test")
def run_parser_test(
    req: ParserTestRequest,
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
):
    try:
        return test_custom_parser(req.parserType, req.pattern, req.sampleLogs)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid parser pattern: {exc}")


@router.get("/parsers")
def list_custom_parsers(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_EVENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = db.query(CustomParserModel).filter(CustomParserModel.org_id == tenant_id).all()
    return [r.to_dict() for r in rows]


@router.post("/parsers")
def save_custom_parser(
    req: ParserSaveRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        if req.sampleLog:
            test_custom_parser(req.parserType, req.pattern, [req.sampleLog])
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid parser pattern: {exc}")
    p = CustomParserModel(
        id=f"PRS-{uuid.uuid4().hex[:8].upper()}",
        org_id=tenant_id,
        name=req.name.strip(),
        sourcetype=req.sourcetype.strip(),
        parser_type=req.parserType.upper(),
        pattern=req.pattern,
        sample_log=req.sampleLog or "",
        created_by=current_user.name or current_user.email,
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return p.to_dict()


@router.post("/hec")
def ingest_hec_batch(
    req: HECBatchRequest,
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
):
    org_id = _authenticate_ingest_caller(db, x_api_key, authorization)
    res = ingest_canonical_events(
        req.events,
        org_id=org_id,
        default_source=req.source or "HEC",
        default_source_type="AUTHORIZED_API",
        ingest_channel="HEC",
        db=db,
    )
    return {
        "status": "success",
        "orgId": org_id,
        "ingested": res["accepted"],
        "dlq": res["dlq"],
        "eventIds": res["acceptedIds"],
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
    parsed_events = [parse_syslog_line(line, fallback_ip=client_ip) for line in req.lines if line.strip()]
    res = ingest_canonical_events(
        parsed_events,
        org_id=org_id,
        default_source="Syslog",
        default_source_type="AUTHORIZED_API",
        ingest_channel="SYSLOG",
        db=db,
    )
    return {
        "status": "success",
        "orgId": org_id,
        "parsedCount": res["accepted"],
        "dlqCount": res["dlq"],
        "eventIds": res["acceptedIds"],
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
    Unified Ingestion Endpoint (`POST /api/v1/ingest`).
    Supports single event, list of events, or `{"events": [...]}` batches.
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

    res = ingest_canonical_events(
        raw_events,
        org_id=org_id,
        default_source="FluentBit/Agent" if fwd else "IngestAPI",
        default_source_type="ENDPOINT_FORWARDER" if fwd else "AUTHORIZED_API",
        default_hostname=fwd.hostname if fwd else "unknown",
        default_os_type=fwd.os_type if fwd else "unknown",
        default_agent_id=fwd.id if fwd else None,
        device_id=(fwd.assigned_asset_id or fwd.id) if fwd else None,
        ingest_channel="UNIFIED_INGEST",
        db=db,
    )

    if fwd and res["accepted"] > 0:
        now = datetime.datetime.now(datetime.timezone.utc)
        fwd.events_delivered = (fwd.events_delivered or 0) + res["accepted"]
        fwd.last_event_time = now
        fwd.last_event_indexed_at = now
        fwd.last_heartbeat = now
        if fwd.status in ("ENROLLED", "CONNECTING", "DISCONNECTED", "ACTIVE", "CONNECTED"):
            fwd.status = "TELEMETRY_ACTIVE"
        db.commit()

    return {
        "status": "partial_failure" if res["failed"] > 0 else "success",
        "orgId": org_id,
        "accepted": res["accepted"],
        "rejected": res["rejected"],
        "dlq": res["dlq"],
        "duplicate": res["duplicate"],
        "failed": res["failed"],
        "acceptedIds": res["acceptedIds"],
        "errors": res["errors"],
    }
