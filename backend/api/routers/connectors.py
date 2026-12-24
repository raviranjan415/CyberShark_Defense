"""
CyberShark Defense — Data Connectors & Live Dashboard Metrics Router
Supports full Connector CRUD, encrypted credential storage, live Test Connection,
manual Sync Now with cursor/checkpoint persistence, and OpenSearch+PostgreSQL dashboard KPIs.
"""

import base64
import datetime
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import socket
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status
import httpx
import psutil
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, require_permission, verify_tenant_access
from backend.config import settings
from backend.database.models import (
    AIProviderConfigModel,
    AIUsageMetricModel,
    AlertModel,
    AssetModel,
    ConnectorModel,
    EscalationRecordModel,
    EvidenceModel,
    ForwarderModel,
    IncidentModel,
    MITREMappingModel,
    PendingDetectionModel,
    SOARActionModel,
    SourceMonitorModel,
    TriageReviewModel,
    UserModel,
)
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.detection_engine import detection_engine
from backend.engine.event_store import event_store
from backend.engine.source_monitor import serialize as serialize_source_monitor
from backend.infrastructure.opensearch import opensearch_service

router = APIRouter(tags=["Connectors & Data Sources"])

SECRET_KEY_NAMES = ("secret", "password", "token", "api_key", "apikey", "private_key")


def _module_available(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except Exception:
        return False


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _as_utc(dt: Optional[datetime.datetime]) -> Optional[datetime.datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


CONNECTOR_CATALOG: List[Dict[str, Any]] = [
    {"id": "CAT-01", "type": "WINDOWS_FORWARDER", "name": "CyberShark Windows Forwarder", "category": "Endpoint", "protocol": "HTTPS + Disk Queue", "parser": "windows_security_evtx", "requiresCredentials": True, "requiredModule": None, "native": True, "description": "Real-time Windows Event Log, Sysmon, FIM, and Inventory telemetry."},
    {"id": "CAT-02", "type": "LINUX_FORWARDER", "name": "CyberShark Linux Forwarder", "category": "Endpoint", "protocol": "HTTPS + Disk Queue", "parser": "linux_syslog_auditd", "requiresCredentials": True, "requiredModule": None, "native": True, "description": "Linux journald, auth.log, auditd, and FIM collector."},
    {"id": "CAT-03", "type": "SYSLOG", "name": "Syslog UDP/TCP Collector", "category": "Network", "protocol": "UDP/TCP 514/5514", "parser": "syslog_rfc5424", "requiresCredentials": False, "requiredModule": None, "native": True, "description": "RFC 3164 / RFC 5424 firewall, switch, and router syslog ingestion."},
    {"id": "CAT-04", "type": "SYSLOG_TLS", "name": "Syslog over TLS", "category": "Network", "protocol": "TLS 6514", "parser": "syslog_rfc5424", "requiresCredentials": True, "requiredModule": None, "native": True, "description": "Mutual-TLS encrypted enterprise syslog transport."},
    {"id": "CAT-05", "type": "REST_API", "name": "Generic Authenticated REST Poller", "category": "Integration", "protocol": "HTTPS JSON", "parser": "json_generic", "requiresCredentials": True, "requiredModule": None, "native": True, "description": "Cursor-checkpointed JSON/REST API polling with circuit breaker."},
    {"id": "CAT-06", "type": "WEBHOOK", "name": "Signed Webhook Receiver", "category": "Integration", "protocol": "HTTPS HMAC", "parser": "json_generic", "requiresCredentials": True, "requiredModule": None, "native": True, "description": "Inbound HMAC-authenticated security webhook ingestion."},
    {"id": "CAT-07", "type": "LINUX_AUDITD", "name": "Linux Auditd Syscall Stream", "category": "Endpoint", "protocol": "Forwarder/File", "parser": "linux_auditd", "requiresCredentials": False, "requiredModule": None, "native": True, "description": "Process execve and privileged syscall trail collector."},
    {"id": "CAT-08", "type": "WEC", "name": "Windows Event Collector (WinRM)", "category": "Endpoint", "protocol": "WinRM / HTTP", "parser": "windows_evtx_xml", "requiresCredentials": True, "requiredModule": "pywinrm", "native": False, "description": "Agentless Windows Event Forwarding subscription bridge."},
    {"id": "CAT-09", "type": "AWS_CLOUDTRAIL", "name": "AWS CloudTrail Audit", "category": "Cloud", "protocol": "AWS API / SQS-S3", "parser": "json_aws_cloudtrail", "requiresCredentials": True, "requiredModule": "boto3", "native": False, "description": "AWS IAM, KMS, EC2, and STS audit trail collector."},
    {"id": "CAT-10", "type": "AWS_S3", "name": "Amazon S3 Security Bucket", "category": "Cloud", "protocol": "AWS S3 API", "parser": "json_s3_logs", "requiresCredentials": True, "requiredModule": "boto3", "native": False, "description": "VPC Flow Logs, ALB access logs, and GuardDuty exports."},
    {"id": "CAT-11", "type": "M365_ENTRA", "name": "Microsoft 365 & Entra ID", "category": "Identity", "protocol": "Graph API OAuth2", "parser": "m365_audit_json", "requiresCredentials": True, "requiredModule": None, "native": False, "description": "Entra ID sign-ins, Exchange audit, and Defender alerts."},
    {"id": "CAT-12", "type": "GOOGLE_WORKSPACE", "name": "Google Workspace Reports API", "category": "Identity", "protocol": "OAuth2 Service Acct", "parser": "gws_reports_json", "requiresCredentials": True, "requiredModule": "googleapiclient", "native": False, "description": "Admin, Drive, and SSO audit events."},
    {"id": "CAT-13", "type": "K8S_AUDIT", "name": "Kubernetes Audit Policy Stream", "category": "Container", "protocol": "Webhook / API Server", "parser": "k8s_audit_json", "requiresCredentials": True, "requiredModule": None, "native": False, "description": "kube-apiserver audit events and pod exec tracking."},
    {"id": "CAT-14", "type": "AZURE_EVENT_HUB", "name": "Azure Activity & Event Hub", "category": "Cloud", "protocol": "AMQP / HTTPS", "parser": "azure_activity_json", "requiresCredentials": True, "requiredModule": "azure.eventhub", "native": False, "description": "Azure Monitor and Defender for Cloud event hub stream."},
    {"id": "CAT-15", "type": "GCP_PUBSUB", "name": "Google Cloud Logging Pub/Sub", "category": "Cloud", "protocol": "gRPC / HTTPS", "parser": "gcp_audit_json", "requiresCredentials": True, "requiredModule": "google.cloud.pubsub_v1", "native": False, "description": "GCP Cloud Audit Logs and VPC Flow Pub/Sub pull."},
    {"id": "CAT-16", "type": "OKTA_GITHUB_WEBHOOK", "name": "Okta / GitHub Audit Stream", "category": "Identity", "protocol": "HTTPS Token / Poller", "parser": "okta_github_json", "requiresCredentials": True, "requiredModule": None, "native": False, "description": "SSO MFA changes, token creation, and repo admin audit events."},
]
CATALOG_BY_TYPE: Dict[str, Dict[str, Any]] = {c["type"]: c for c in CONNECTOR_CATALOG}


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
    out = []
    for c in connectors:
        d = c.to_dict()
        ckpt = json.loads(c.cursor_checkpoint_json or "{}") if c.cursor_checkpoint_json else {}
        d["circuitBreaker"] = ckpt.get("circuitBreaker", {"state": "CLOSED", "failureCount": 0, "nextRetryAt": None})
        out.append(d)
    return out


@router.get("/connectors/catalog")
def get_connector_catalog(
    current_user: UserModel = Depends(get_current_user),
):
    enriched = []
    for item in CONNECTOR_CATALOG:
        mod = item.get("requiredModule")
        sdk_ok = True if not mod else _module_available(mod)
        if item["native"]:
            availability = "AVAILABLE"
            reason = "Built-in CyberShark collector/adapter ready."
        elif mod and not sdk_ok:
            availability = "BLOCKED"
            reason = f"Blocked: optional SDK '{mod}' not installed and no REST endpoint configured."
        else:
            availability = "REQUIRES_CREDENTIALS"
            reason = "Requires configured external HTTPS endpoint and tenant credentials."
        enriched.append({
            **item,
            "sdkAvailable": sdk_ok,
            "availability": availability,
            "statusDetail": reason,
        })
    return {"adapters": enriched, "totalAdapters": len(enriched)}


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
    cat = CATALOG_BY_TYPE.get(c_type)
    mod_ok = True if (not cat or not cat.get("requiredModule")) else _module_available(cat["requiredModule"])
    has_creds = any(any(sk in k.lower() for sk in SECRET_KEY_NAMES) and v for k, v in cfg.items())

    if "AWS" in c_type or "CLOUD" in c_type:
        sample = {"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "awsRegion": cfg.get("region", "us-east-1")}
    elif "WINDOWS" in c_type:
        sample = {"EventID": 4624, "Channel": "Security", "TargetUserName": "administrator"}
    elif "WAZUH" in c_type or "CYBERSHARK" in c_type:
        sample = {"rule": {"id": "5710", "level": 10}, "agent": {"name": "endpoint"}}
    else:
        sample = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"), "message": "Connection test schema"}

    if probe_mode == "LOCAL_SCHEMA_VALIDATION":
        live_status = "BLOCKED" if (cat and not cat["native"] and (not mod_ok or not has_creds)) else "SCHEMA_VALIDATED"
        conn_status = "SCHEMA_VALIDATED"
    else:
        live_status = "CONNECTED" if reachable else "ERROR"
        conn_status = "CONNECTED" if reachable else "ERROR"

    return {
        "success": reachable,
        "reachable": reachable,
        "probeMode": probe_mode,
        "probeError": probe_error,
        "latencyMs": latency_ms,
        "status": conn_status,
        "liveIntegrationStatus": live_status,
        "sampleEvent": sample if reachable else None,
        "recommendedParser": f"{req.type.lower()}_parser",
        "detectedFields": list(sample.keys()),
    }


@router.post("/connectors/{conn_id}/sync")
def sync_connector_now(
    conn_id: str,
    force: bool = False,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_CONNECTORS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Manual 'Sync Now': probes or polls configured HTTP/API source using encrypted credentials &
    persisted cursor checkpoint, enforces circuit breaker/backoff, and reports BLOCKED cleanly when
    cloud/SaaS prerequisites are unconfigured.
    """
    conn = db.query(ConnectorModel).filter(ConnectorModel.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    verify_tenant_access(conn.org_id, tenant_id)

    cfg = json.loads(conn.config_json or "{}")
    creds = decrypt_credentials(conn.credentials_encrypted) if conn.credentials_encrypted else {}
    checkpoint = json.loads(conn.cursor_checkpoint_json or "{}")
    cb = checkpoint.get("circuitBreaker") or {"state": "CLOSED", "failureCount": 0, "nextRetryAt": None}
    now = _utc_now()

    if not force and cb.get("state") == "OPEN" and cb.get("nextRetryAt"):
        try:
            retry_dt = _as_utc(datetime.datetime.fromisoformat(str(cb["nextRetryAt"]).replace("Z", "+00:00")))
            if retry_dt and now < retry_dt:
                return {
                    "synced": False,
                    "status": "BLOCKED",
                    "blockedByCircuitBreaker": True,
                    "circuitBreaker": cb,
                    "connector": conn.to_dict(),
                    "error": f"Circuit breaker OPEN after repeated failures; retry after {cb['nextRetryAt']}.",
                }
            cb["state"] = "HALF_OPEN"
        except Exception:
            cb["state"] = "HALF_OPEN"

    conn.last_sync_at = now
    target_url = cfg.get("url") or cfg.get("endpoint")
    cat = CATALOG_BY_TYPE.get((conn.type or "").upper())
    if not target_url and cat and not cat["native"]:
        mod = cat.get("requiredModule")
        reason = (
            f"BLOCKED: External adapter '{conn.type}' requires '{mod}' SDK or configured HTTPS endpoint + credentials."
            if (mod and not _module_available(mod)) or not creds
            else f"BLOCKED: External adapter '{conn.type}' has no live API endpoint URL configured."
        )
        conn.status = "BLOCKED"
        conn.last_error = reason
        conn.health_details = reason[:180]
        checkpoint["circuitBreaker"] = cb
        conn.cursor_checkpoint_json = json.dumps(checkpoint)
        db.commit()
        db.refresh(conn)
        return {"synced": False, "ingested": 0, "status": "BLOCKED", "connector": conn.to_dict(), "error": reason}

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
            fails = int(cb.get("failureCount", 0)) + 1
            backoff_sec = min(300, (2 ** min(fails, 6)) * 5)
            cb = {
                "state": "OPEN" if fails >= 3 else "CLOSED",
                "failureCount": fails,
                "backoffSeconds": backoff_sec,
                "nextRetryAt": (now + datetime.timedelta(seconds=backoff_sec)).isoformat(),
                "lastFailureAt": now.isoformat(),
            }
            checkpoint["circuitBreaker"] = cb
            conn.cursor_checkpoint_json = json.dumps(checkpoint)
            conn.status = "ERROR"
            conn.last_error = str(exc)[:480]
            conn.health_details = f"Sync error (circuit={cb['state']}): {conn.last_error[:150]}"
            db.commit()
            db.refresh(conn)
            return {"synced": False, "ingested": 0, "circuitBreaker": cb, "connector": conn.to_dict(), "error": conn.last_error}
    else:
        probe_mode, reachable, probe_error, _ = _probe_target(cfg)
        if not reachable:
            fails = int(cb.get("failureCount", 0)) + 1
            backoff_sec = min(300, (2 ** min(fails, 6)) * 5)
            cb = {
                "state": "OPEN" if fails >= 3 else "CLOSED",
                "failureCount": fails,
                "backoffSeconds": backoff_sec,
                "nextRetryAt": (now + datetime.timedelta(seconds=backoff_sec)).isoformat(),
                "lastFailureAt": now.isoformat(),
            }
            checkpoint["circuitBreaker"] = cb
            conn.cursor_checkpoint_json = json.dumps(checkpoint)
            conn.status = "ERROR"
            conn.last_error = probe_error
            conn.health_details = f"Reachability failed ({probe_mode}): {probe_error}"
            db.commit()
            db.refresh(conn)
            return {"synced": False, "ingested": 0, "circuitBreaker": cb, "connector": conn.to_dict(), "error": probe_error}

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
    checkpoint["circuitBreaker"] = {"state": "CLOSED", "failureCount": 0, "backoffSeconds": 0, "nextRetryAt": None}
    conn.cursor_checkpoint_json = json.dumps(checkpoint)
    conn.status = "CONNECTED"
    conn.last_error = None
    conn.health_details = f"Synced {ingested} event(s) cleanly" if target_url else "Endpoint check passed; awaiting stream push"
    db.commit()
    db.refresh(conn)
    return {"synced": True, "ingested": ingested, "circuitBreaker": checkpoint["circuitBreaker"], "connector": conn.to_dict()}


@router.get("/connectors/{conn_id}/health")
def get_connector_health(
    conn_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    conn = db.query(ConnectorModel).filter(ConnectorModel.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    verify_tenant_access(conn.org_id, tenant_id)
    ckpt = json.loads(conn.cursor_checkpoint_json or "{}") if conn.cursor_checkpoint_json else {}
    return {
        "connectorId": conn.id,
        "name": conn.name,
        "type": conn.type,
        "status": conn.status,
        "eps": conn.eps,
        "lagSeconds": conn.lag_seconds,
        "eventsReceived": conn.events_received,
        "eventsProcessed": conn.events_processed,
        "eventsFailed": conn.events_failed,
        "lastSyncAt": conn.last_sync_at.isoformat() if conn.last_sync_at else None,
        "lastEventTime": conn.last_event_time.isoformat() if conn.last_event_time else None,
        "lastError": conn.last_error,
        "healthDetails": conn.health_details,
        "circuitBreaker": ckpt.get("circuitBreaker", {"state": "CLOSED", "failureCount": 0, "nextRetryAt": None}),
    }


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


def _compute_soc_performance(db: Session, tenant_id: str) -> Dict[str, Any]:
    from collections import Counter

    now = _utc_now()
    incidents = db.query(IncidentModel).filter(IncidentModel.org_id == tenant_id).all()
    alerts = db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all()
    alerts_by_id = {a.id: a for a in alerts}
    reviews = db.query(TriageReviewModel).filter(TriageReviewModel.org_id == tenant_id).all()
    escalations = db.query(EscalationRecordModel).filter(EscalationRecordModel.org_id == tenant_id).count()
    soar_actions = db.query(SOARActionModel).filter(SOARActionModel.org_id == tenant_id).all()
    evidence_rows = db.query(EvidenceModel).filter(EvidenceModel.org_id == tenant_id).all()
    sources = db.query(SourceMonitorModel).filter(SourceMonitorModel.org_id == tenant_id).all()
    ai_providers = db.query(AIProviderConfigModel).filter(AIProviderConfigModel.org_id == tenant_id).all()
    ai_usage = db.query(AIUsageMetricModel).filter(AIUsageMetricModel.org_id == tenant_id).all()
    pending_jobs = db.query(PendingDetectionModel).filter(PendingDetectionModel.org_id == tenant_id).count()

    mttd_samples: List[float] = []
    mtta_samples: List[float] = []
    mtti_samples: List[float] = []
    mttr_resolve_samples: List[float] = []
    sla_tracked = 0
    sla_met = 0
    workload_counter: Counter[str] = Counter()

    for inc in incidents:
        inc_created = _as_utc(inc.created_at)
        inc_updated = _as_utc(inc.updated_at)
        a_ids = json.loads(inc.alert_ids or "[]")
        for aid in a_ids:
            al = alerts_by_id.get(aid)
            if al and al.timestamp and inc_created:
                diff = (_as_utc(inc_created) - _as_utc(al.timestamp)).total_seconds() / 60.0
                if diff >= 0:
                    mttd_samples.append(diff)

        ownership = json.loads(getattr(inc, "ownership_history_json", None) or "[]")
        first_assign_dt = None
        if ownership and isinstance(ownership, list):
            ts_str = ownership[0].get("assignedAt") or ownership[0].get("at")
            if ts_str:
                try:
                    first_assign_dt = _as_utc(datetime.datetime.fromisoformat(str(ts_str).replace("Z", "+00:00")))
                except Exception:
                    first_assign_dt = None
        if first_assign_dt and inc_created:
            diff_a = (first_assign_dt - inc_created).total_seconds() / 60.0
            if diff_a >= 0:
                mtta_samples.append(diff_a)
            if (inc.status or "").upper() in ("INVESTIGATING", "CONTAINMENT", "ERADICATION", "RESOLVED", "CLOSED") and inc_updated:
                diff_i = (inc_updated - first_assign_dt).total_seconds() / 60.0
                if diff_i >= 0:
                    mtti_samples.append(diff_i)

        if (inc.status or "").upper() in ("RESOLVED", "CLOSED") and inc_created and inc_updated:
            diff_r = (inc_updated - inc_created).total_seconds() / 60.0
            if diff_r >= 0:
                mttr_resolve_samples.append(diff_r)
        else:
            workload_counter[inc.assigned_analyst or "Unassigned"] += 1

        if inc.sla_due_at is not None:
            sla_tracked += 1
            sla_due = _as_utc(inc.sla_due_at)
            if (inc.status or "").upper() == "CLOSED":
                if inc_updated is None or inc_updated <= sla_due:
                    sla_met += 1
            elif now <= sla_due:
                sla_met += 1

    inc_by_id = {i.id: i for i in incidents}
    mttr_respond_samples: List[float] = []
    finalized_soar = 0
    executed_soar = 0
    for act in soar_actions:
        if act.approval_status in ("EXECUTED", "VERIFIED", "DISPATCH_FAILED", "REJECTED", "ROLLED_BACK"):
            finalized_soar += 1
        if act.approval_status in ("EXECUTED", "VERIFIED"):
            executed_soar += 1
        if act.incident_id in inc_by_id and act.executed_at and inc_by_id[act.incident_id].created_at:
            diff_s = (_as_utc(act.executed_at) - _as_utc(inc_by_id[act.incident_id].created_at)).total_seconds() / 60.0
            if diff_s >= 0:
                mttr_respond_samples.append(diff_s)

    linked_alerts = {aid for inc in incidents for aid in json.loads(inc.alert_ids or "[]")}
    fp_reviews = sum(1 for r in reviews if (r.decision or "").upper() == "FALSE_POSITIVE")

    monitored_sources = [serialize_source_monitor(s, now) for s in sources if (s.expected_minutes or 0) > 0]
    healthy_src = sum(1 for s in monitored_sources if s["state"] == "HEALTHY")
    delayed_src = sum(1 for s in monitored_sources if s["state"] == "DELAYED")
    missing_src = sum(1 for s in monitored_sources if s["state"] == "SILENT")

    verified_ev = sum(1 for e in evidence_rows if bool(e.integrity_verified))
    proc = psutil.Process(os.getpid())
    net_io = psutil.net_io_counters()
    disk = shutil.disk_usage(os.getcwd())
    det_lat = detection_engine.get_latency_metrics()

    def _avg_or_none(vals: List[float]) -> Optional[float]:
        return round(sum(vals) / len(vals), 2) if vals else None

    return {
        "mttdMinutes": _avg_or_none(mttd_samples),
        "mttaMinutes": _avg_or_none(mtta_samples),
        "mttiMinutes": _avg_or_none(mtti_samples),
        "mttrRespondMinutes": _avg_or_none(mttr_respond_samples),
        "mttrResolveMinutes": _avg_or_none(mttr_resolve_samples),
        "alertToIncidentConversionPct": round((len(linked_alerts) / len(alerts)) * 100.0, 2) if alerts else 0.0,
        "falsePositiveRatePct": round((fp_reviews / len(reviews)) * 100.0, 2) if reviews else None,
        "escalationRatePct": round((escalations / len(incidents)) * 100.0, 2) if incidents else 0.0,
        "analystWorkload": [{"analyst": k, "openIncidents": v} for k, v in workload_counter.most_common(12)],
        "automationSuccessRatePct": round((executed_soar / finalized_soar) * 100.0, 2) if finalized_soar else None,
        "slaCompliancePct": round((sla_met / sla_tracked) * 100.0, 2) if sla_tracked else None,
        "sourceCoveragePct": round((healthy_src / len(monitored_sources)) * 100.0, 2) if monitored_sources else 100.0,
        "healthySourcesCount": healthy_src,
        "delayedSourcesCount": delayed_src,
        "missingSourcesCount": missing_src,
        "monitoredSourcesTotal": len(monitored_sources),
        "evidenceIntegrityPct": round((verified_ev / len(evidence_rows)) * 100.0, 2) if evidence_rows else 100.0,
        "evidenceVerifiedCount": verified_ev,
        "evidenceTotalCount": len(evidence_rows),
        "aiModelHealth": {
            "configuredProviders": len(ai_providers),
            "healthyProviders": sum(1 for p in ai_providers if p.health_status == "HEALTHY"),
            "totalRequests": len(ai_usage),
            "avgLatencyMs": round(sum((u.latency_ms or 0.0) for u in ai_usage) / len(ai_usage), 2) if ai_usage else 0.0,
            "totalEstimatedCostUsd": round(sum((u.estimated_cost_usd or 0.0) for u in ai_usage), 6),
        },
        "systemPerformance": {
            "cpuPercent": psutil.cpu_percent(interval=None),
            "memoryRssMb": round(proc.memory_info().rss / (1024 * 1024), 2),
            "memorySystemPct": psutil.virtual_memory().percent,
            "diskFreeGb": round(disk.free / (1024 ** 3), 2),
            "diskUsedPct": round((disk.used / max(disk.total, 1)) * 100.0, 2),
            "networkBytesSent": int(getattr(net_io, "bytes_sent", 0) or 0),
            "networkBytesRecv": int(getattr(net_io, "bytes_recv", 0) or 0),
            "queueBacklog": pending_jobs,
            "indexingDelayMs": float(det_lat.get("avg_latency_ms", 0.0) if isinstance(det_lat, dict) else 0.0),
            "workerThreadHealth": "HEALTHY" if pending_jobs < 1000 else "DEGRADED",
        },
        "formulas": {
            "mttdMinutes": "mean(incident.created_at - linked_alert.timestamp) in minutes",
            "mttaMinutes": "mean(first_ownership_assignment - incident.created_at) in minutes",
            "mttiMinutes": "mean(investigating_timestamp - first_ownership_assignment) in minutes",
            "mttrRespondMinutes": "mean(first_soar_action.executed_at - incident.created_at) in minutes",
            "mttrResolveMinutes": "mean(resolved_or_closed_incident.updated_at - incident.created_at) in minutes",
            "alertToIncidentConversionPct": "count(distinct linked alert_ids) / total_alerts * 100",
            "falsePositiveRatePct": "count(triage_reviews where decision == FALSE_POSITIVE) / total_triage_reviews * 100",
            "slaCompliancePct": "count(sla_tracked_incidents meeting sla_due_at) / sla_tracked_incidents * 100",
            "sourceCoveragePct": "count(monitored sources in HEALTHY state) / total monitored sources * 100",
            "evidenceIntegrityPct": "count(evidence items with integrity_verified == true) / total evidence * 100",
        },
        "asOf": now.isoformat(),
    }


@router.get("/dashboard/soc-performance")
def get_soc_performance_metrics(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return _compute_soc_performance(db, tenant_id)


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
    soc_perf = _compute_soc_performance(db, tenant_id)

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
        "socPerformance": soc_perf,
    }
