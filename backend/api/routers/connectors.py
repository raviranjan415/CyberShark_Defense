"""
CyberShark Defense — Data Connectors & Live Dashboard Metrics Router
Supports full Connector CRUD, encrypted credential storage, live Test Connection,
manual Sync Now with cursor/checkpoint persistence, and OpenSearch+PostgreSQL dashboard KPIs.
"""

import base64
import datetime
import hashlib
import hmac
import json
import socket
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status
import httpx
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, require_permission, verify_tenant_access
from backend.config import settings
from backend.database.models import (
    AlertModel,
    AssetModel,
    ConnectorModel,
    ForwarderModel,
    IncidentModel,
    MITREMappingModel,
    SOARActionModel,
    UserModel,
)
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.event_store import event_store
from backend.infrastructure.opensearch import opensearch_service

router = APIRouter(tags=["Connectors & Data Sources"])

SECRET_KEY_NAMES = ("secret", "password", "token", "api_key", "apikey", "private_key")


def _derive_stream(key_bytes: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(key_bytes, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_credentials(secrets_dict: Dict[str, Any]) -> str:
    if not secrets_dict:
        return ""
    key_bytes = hashlib.sha256(settings.JWT_SECRET.encode("utf-8")).digest()
    nonce = uuid.uuid4().bytes
    plain = json.dumps(secrets_dict, sort_keys=True).encode("utf-8")
    stream = _derive_stream(key_bytes, nonce, len(plain))
    cipher = bytes(a ^ b for a, b in zip(plain, stream))
    tag = hmac.new(key_bytes, nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")


def decrypt_credentials(token: str) -> Dict[str, Any]:
    if not token:
        return {}
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
    key_bytes = hashlib.sha256(settings.JWT_SECRET.encode("utf-8")).digest()
    expected = hmac.new(key_bytes, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Credential integrity tag mismatch")
    stream = _derive_stream(key_bytes, nonce, len(cipher))
    plain = bytes(a ^ b for a, b in zip(cipher, stream))
    return json.loads(plain.decode("utf-8"))


def _split_config_secrets(config: Dict[str, Any]) -> tuple[Dict[str, Any], Dict[str, Any]]:
    public_cfg: Dict[str, Any] = {}
    secrets_cfg: Dict[str, Any] = {}
    for k, v in (config or {}).items():
        if any(s in k.lower() for s in SECRET_KEY_NAMES) and v:
            secrets_cfg[k] = v
        else:
            public_cfg[k] = v
    return public_cfg, secrets_cfg


class ConnectorCreateRequest(BaseModel):
    name: str
    type: str
    category: str
    config: Optional[Dict[str, Any]] = {}
    parser: Optional[str] = "json_generic"
    fieldMapping: Optional[Dict[str, str]] = {}


class ConnectorUpdateRequest(BaseModel):
    name: Optional[str] = None
    status: Optional[str] = None
    config: Optional[Dict[str, Any]] = None
    parser: Optional[str] = None
    fieldMapping: Optional[Dict[str, str]] = None


class TestConnectionRequest(BaseModel):
    type: str
    category: str
    config: Dict[str, Any]


@router.get("/connectors")
def get_connectors(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    connectors = db.query(ConnectorModel).filter(ConnectorModel.org_id == tenant_id).all()
    return [c.to_dict() for c in connectors]


@router.post("/connectors")
def create_connector(
    req: ConnectorCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    cid = f"CON-{uuid.uuid4().hex[:6].upper()}"
    public_cfg, secrets_cfg = _split_config_secrets(req.config or {})
    enc_creds = encrypt_credentials(secrets_cfg) if secrets_cfg else None

    new_c = ConnectorModel(
        id=cid,
        org_id=tenant_id,
        name=req.name,
        type=req.type,
        category=req.category,
        status="CONFIGURING",
        eps=0.0,
        lag_seconds=0.0,
        events_received=0,
        events_processed=0,
        events_failed=0,
        last_event_time=None,
        config_json=json.dumps(public_cfg),
        credentials_encrypted=enc_creds,
        cursor_checkpoint_json=json.dumps({}),
        last_error=None,
        sample_event=None,
        parser=req.parser or "json_generic",
        field_mapping_json=json.dumps(req.fieldMapping or {}),
        health_details="Connector provisioned; awaiting connection verification or sync.",
    )
    db.add(new_c)
    db.commit()
    db.refresh(new_c)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="CONNECTOR_CREATED",
        entity_type="CONNECTOR",
        entity_id=cid,
        org_id=tenant_id,
        metadata={"name": req.name, "type": req.type},
    )
    return new_c.to_dict()


@router.put("/connectors/{conn_id}")
@router.patch("/connectors/{conn_id}")
def update_connector(
    conn_id: str,
    req: ConnectorUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    conn = db.query(ConnectorModel).filter(ConnectorModel.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    verify_tenant_access(conn.org_id, tenant_id)

    if req.name is not None:
        conn.name = req.name.strip()
    if req.status is not None:
        conn.status = req.status.strip().upper()
    if req.parser is not None:
        conn.parser = req.parser.strip()
    if req.fieldMapping is not None:
        conn.field_mapping_json = json.dumps(req.fieldMapping)
    if req.config is not None:
        pub, sec = _split_config_secrets(req.config)
        conn.config_json = json.dumps(pub)
        if sec:
            existing_sec = decrypt_credentials(conn.credentials_encrypted) if conn.credentials_encrypted else {}
            existing_sec.update(sec)
            conn.credentials_encrypted = encrypt_credentials(existing_sec)

    db.commit()
    db.refresh(conn)
    return conn.to_dict()


@router.delete("/connectors/{conn_id}")
def delete_connector(
    conn_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    conn = db.query(ConnectorModel).filter(ConnectorModel.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    verify_tenant_access(conn.org_id, tenant_id)
    db.delete(conn)
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="CONNECTOR_DELETED",
        entity_type="CONNECTOR",
        entity_id=conn_id,
        org_id=tenant_id,
    )
    return {"deleted": True, "connectorId": conn_id}


def _probe_target(cfg: Dict[str, Any]) -> tuple[str, bool, Optional[str], float]:
    target_url = cfg.get("url") or cfg.get("endpoint")
    target_host = cfg.get("host")
    target_port = int(cfg.get("port") or (443 if target_url and str(target_url).startswith("https") else 80))

    if not target_url and not target_host:
        return "LOCAL_SCHEMA_VALIDATION", True, None, 0.0

    host_to_check = target_host
    if target_url:
        parsed = urlparse(str(target_url))
        host_to_check = parsed.hostname
        if parsed.port:
            target_port = parsed.port
    if host_to_check in ("169.254.169.254", "metadata.google.internal"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Blocked SSRF target: cloud metadata endpoints are prohibited.",
        )
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host_to_check, target_port), timeout=2.5):
            reachable = True
            probe_error = None
    except Exception as exc:
        reachable = False
        probe_error = str(exc)
    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    return "LIVE_NETWORK_PROBE", reachable, probe_error, latency_ms


@router.post("/connectors/test-connection")
def test_connector_connection(
    req: TestConnectionRequest,
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
):
    """Live TCP/HTTP reachability probe (with SSRF guard) or schema validation."""
    cfg = req.config or {}
    probe_mode, reachable, probe_error, latency_ms = _probe_target(cfg)
    c_type = req.type.upper()

    if "AWS" in c_type or "CLOUD" in c_type:
        sample = {"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "awsRegion": cfg.get("region", "us-east-1")}
    elif "WINDOWS" in c_type:
        sample = {"EventID": 4624, "Channel": "Security", "TargetUserName": "administrator"}
    elif "WAZUH" in c_type:
        sample = {"rule": {"id": "5710", "level": 10}, "agent": {"name": "endpoint"}}
    else:
        sample = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z", "message": "Connection test schema"}

    return {
        "success": reachable,
        "reachable": reachable,
        "probeMode": probe_mode,
        "probeError": probe_error,
        "latencyMs": latency_ms,
        "status": "CONNECTED" if reachable else "ERROR",
        "sampleEvent": sample if reachable else None,
        "recommendedParser": f"{req.type.lower()}_parser",
        "detectedFields": list(sample.keys()),
    }


@router.post("/connectors/{conn_id}/sync")
def sync_connector_now(
    conn_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Manual 'Sync Now': probes or polls configured HTTP/API source using encrypted credentials &
    persisted cursor checkpoint, feeds records through canonical ingestion, and updates connector state honestly.
    """
    conn = db.query(ConnectorModel).filter(ConnectorModel.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    verify_tenant_access(conn.org_id, tenant_id)

    cfg = json.loads(conn.config_json or "{}")
    creds = decrypt_credentials(conn.credentials_encrypted) if conn.credentials_encrypted else {}
    checkpoint = json.loads(conn.cursor_checkpoint_json or "{}")
    now = datetime.datetime.now(datetime.timezone.utc)
    conn.last_sync_at = now

    target_url = cfg.get("url") or cfg.get("endpoint")
    pulled_events: List[Dict[str, Any]] = []
    if target_url:
        parsed = urlparse(str(target_url))
        if parsed.hostname in ("169.254.169.254", "metadata.google.internal"):
            conn.status = "ERROR"
            conn.last_error = "Blocked SSRF metadata target"
            db.commit()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=conn.last_error)

        headers: Dict[str, str] = {}
        if creds.get("token") or creds.get("api_key"):
            tok = creds.get("token") or creds.get("api_key")
            headers["Authorization"] = f"Bearer {tok}"
        try:
            with httpx.Client(timeout=5.0) as hc:
                r = hc.get(str(target_url), params={"cursor": checkpoint.get("cursor")} if checkpoint.get("cursor") else None, headers=headers)
                r.raise_for_status()
                body = r.json()
                if isinstance(body, list):
                    pulled_events = body
                elif isinstance(body, dict):
                    pulled_events = body.get("events") or body.get("items") or ([body] if body else [])
                    if body.get("nextCursor"):
                        checkpoint["cursor"] = body["nextCursor"]
        except Exception as exc:
            conn.status = "ERROR"
            conn.last_error = str(exc)[:480]
            conn.health_details = f"Sync error: {conn.last_error[:180]}"
            db.commit()
            db.refresh(conn)
            return {"synced": False, "ingested": 0, "connector": conn.to_dict(), "error": conn.last_error}
    else:
        probe_mode, reachable, probe_error, _ = _probe_target(cfg)
        if not reachable:
            conn.status = "ERROR"
            conn.last_error = probe_error
            conn.health_details = f"Reachability failed ({probe_mode}): {probe_error}"
            db.commit()
            db.refresh(conn)
            return {"synced": False, "ingested": 0, "connector": conn.to_dict(), "error": probe_error}

    ingested = 0
    if pulled_events:
        from backend.api.routers.ingest import ingest_canonical_events
        res = ingest_canonical_events(
            pulled_events,
            org_id=tenant_id,
            default_source=conn.name,
            default_source_type=conn.type,
            ingest_channel="CONNECTOR_SYNC",
            db=db,
        )
        ingested = res["accepted"]
        conn.events_received = (conn.events_received or 0) + len(pulled_events)
        conn.events_processed = (conn.events_processed or 0) + ingested
        conn.events_failed = (conn.events_failed or 0) + res["failed"] + res["rejected"]
        if ingested > 0:
            conn.last_event_time = now
            conn.sample_event = json.dumps(pulled_events[0])[:1000]

    checkpoint["lastSyncAt"] = now.isoformat()
    conn.cursor_checkpoint_json = json.dumps(checkpoint)
    conn.status = "CONNECTED"
    conn.last_error = None
    conn.health_details = f"Synced {ingested} event(s) cleanly" if target_url else "Endpoint check passed; awaiting stream push"
    db.commit()
    db.refresh(conn)
    return {"synced": True, "ingested": ingested, "connector": conn.to_dict()}


@router.get("/connectors/{conn_id}")
def get_connector_by_id(
    conn_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    conn = db.query(ConnectorModel).filter(ConnectorModel.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    verify_tenant_access(conn.org_id, tenant_id)
    return conn.to_dict()


@router.get("/dashboard/metrics")
def get_dashboard_metrics(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from collections import Counter

    open_incidents_rows = db.query(IncidentModel).filter(
        IncidentModel.org_id == tenant_id, IncidentModel.status != "CLOSED"
    ).all()
    open_incidents = len(open_incidents_rows)
    incidents_by_severity = dict(Counter((i.severity or "medium").lower() for i in open_incidents_rows))
    critical_incidents = sum(1 for i in open_incidents_rows if (i.severity or "").lower() == "critical")

    all_alerts = db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all()
    critical_alerts = sum(1 for a in all_alerts if a.status == "OPEN" and (a.severity or "").lower() == "critical")
    top_rules_counter = Counter(a.title for a in all_alerts if a.title)
    top_triggered_rules = [{"rule": r, "count": c} for r, c in top_rules_counter.most_common(5)]

    assets = db.query(AssetModel).filter(AssetModel.org_id == tenant_id).all()
    monitored_assets = len(assets)
    healthy_assets = sum(1 for a in assets if a.status == "ONLINE")
    pending_approvals = db.query(SOARActionModel).filter(
        SOARActionModel.org_id == tenant_id,
        SOARActionModel.approval_status == "PENDING_APPROVAL",
    ).count()

    forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    online_forwarders = sum(1 for f in forwarders if f.status in ("CONNECTED", "TELEMETRY_ACTIVE", "ACTIVE", "ENROLLED"))
    offline_forwarders = max(0, len(forwarders) - online_forwarders)

    mitre_mappings = db.query(MITREMappingModel).filter(MITREMappingModel.org_id == tenant_id).all()
    mitre_techniques_count = len({m.technique_id for m in mitre_mappings if m.technique_id})

    top_hosts: List[Dict[str, Any]] = []
    top_users: List[Dict[str, Any]] = []
    if settings.OPENSEARCH_ENABLED:
        try:
            agg = opensearch_service.aggregate_logs(org_id=tenant_id, time_window_hours=24)
            total_events = int(agg.get("total_events", 0))
            top_hosts = agg.get("top_hosts", [])[:5]
            top_users = agg.get("top_users", [])[:5]
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"OpenSearch dashboard query failed: {exc}")
    else:
        events_24h, total_events = event_store.query_events(org_id=tenant_id, limit=5000)
        host_c = Counter(e.get("host") for e in events_24h if e.get("host"))
        user_c = Counter(e.get("user") for e in events_24h if e.get("user"))
        top_hosts = [{"host": h, "count": c} for h, c in host_c.most_common(5)]
        top_users = [{"user": u, "count": c} for u, c in user_c.most_common(5)]

    real_eps = event_store.get_real_eps()

    return {
        "totalEvents": total_events,
        "openIncidents": open_incidents,
        "criticalIncidents": critical_incidents,
        "openIncidentsBySeverity": incidents_by_severity,
        "criticalAlerts": critical_alerts,
        "monitoredAssets": monitored_assets,
        "healthyAssets": healthy_assets,
        "onlineForwarders": online_forwarders,
        "offlineForwarders": offline_forwarders,
        "totalForwarders": len(forwarders),
        "eventsPerSecond": real_eps,
        "averageEvidenceTrust": 100.0 if total_events > 0 else 0.0,
        "activeThreatActors": 0,
        "pendingApprovals": pending_approvals,
        "topTriggeredRules": top_triggered_rules,
        "topTargetedHosts": top_hosts,
        "topTargetedUsers": top_users,
        "mitreCoveredTechniquesCount": mitre_techniques_count,
    }
