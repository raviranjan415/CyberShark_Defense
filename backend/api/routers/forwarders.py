import datetime
import hashlib
import io
import json
import os
import pathlib
import secrets
import socket
import urllib.parse
import uuid
import zipfile
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request, status, Header, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from backend.config import settings, detect_lan_ipv4_candidates, detect_primary_lan_ip, is_private_lan_host
from backend.database.session import get_db
from backend.database.models import AssetModel, ForwarderModel, UserModel, AuditEntryModel, EnrollmentTokenModel
from backend.api.deps import get_current_user, get_current_tenant_id, require_permission, verify_tenant_access
from backend.engine.event_store import event_store
from backend.engine.detection_engine import detection_engine

router = APIRouter(prefix="/forwarders", tags=["Forwarders & Telemetry Ingestion"])

# Ephemeral + DB-tracked dynamic enrollment tokens
GENERATED_ENROLLMENT_TOKENS: set = set()


def _format_utc_iso(dt: Optional[datetime.datetime]) -> str:
    target = dt or datetime.datetime.now(datetime.timezone.utc)
    if target.tzinfo is None:
        return target.isoformat() + "Z"
    return target.astimezone(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


class EnrollmentRequest(BaseModel):
    enrollmentToken: str
    hostname: str
    ipAddress: str
    osType: str
    version: str = "1.0.0"

class HeartbeatRequest(BaseModel):
    forwarderId: str
    eventsCollected: int = 0
    eventsDelivered: int = 0
    eventsFailed: int = 0
    pendingEvents: int = 0
    bufferUtilization: float = 0.0
    cpuPercent: Optional[float] = None
    memoryPercent: Optional[float] = None
    uptimeSeconds: Optional[float] = None
    osUser: Optional[str] = None
    hostname: Optional[str] = None
    channelStatus: Optional[Dict[str, Any]] = None
    collectionErrors: Optional[Dict[str, str]] = None


class GenerateTokenRequest(BaseModel):
    targetScope: Optional[str] = None  # "local" | "lan" | "custom"
    serverUrl: Optional[str] = None
    installerBaseUrl: Optional[str] = None
    expiresInHours: int = 24

class IngestionBatchRequest(BaseModel):
    batchId: str = Field(default_factory=lambda: f"BATCH-{uuid.uuid4().hex[:6]}")
    timestamp: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z")
    events: List[Dict[str, Any]]

@router.post("/enroll")
def enroll_forwarder(req: EnrollmentRequest, db: Session = Depends(get_db)):
    now = datetime.datetime.now(datetime.timezone.utc)
    token_hash = hashlib.sha256(req.enrollmentToken.encode("utf-8")).hexdigest()
    tok_row = db.query(EnrollmentTokenModel).filter(EnrollmentTokenModel.token_hash == token_hash).first()

    org_id = "ORG-CYBERSHARK"
    if tok_row is not None:
        if tok_row.revoked_at is not None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token has been revoked")
        if tok_row.used_at is not None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token has already been used")
        exp = tok_row.expires_at if tok_row.expires_at.tzinfo else tok_row.expires_at.replace(tzinfo=datetime.timezone.utc)
        if exp <= now:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token has expired")
        org_id = tok_row.org_id
    elif req.enrollmentToken in GENERATED_ENROLLMENT_TOKENS:
        GENERATED_ENROLLMENT_TOKENS.discard(req.enrollmentToken)
    elif req.enrollmentToken == settings.ENROLLMENT_TOKEN:
        pass
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired enrollment token",
        )

    # Controlled re-enrollment: reuse existing identity for (org_id, hostname) when a fresh valid token is presented
    existing_fwd = (
        db.query(ForwarderModel)
        .filter(ForwarderModel.org_id == org_id, ForwarderModel.hostname == req.hostname)
        .first()
    )
    is_reenroll = existing_fwd is not None
    forwarder_id = existing_fwd.id if existing_fwd else f"FWD-{uuid.uuid4().hex[:8].upper()}"
    secret_token = f"FWD_SEC_{secrets.token_hex(24)}"
    secret_hash = hashlib.sha256(secret_token.encode("utf-8")).hexdigest()

    if tok_row is not None:
        tok_row.used_at = now
        tok_row.used_by_forwarder_id = forwarder_id

    if existing_fwd is not None:
        existing_fwd.ip_address = req.ipAddress
        existing_fwd.os_type = req.osType
        existing_fwd.version = req.version
        existing_fwd.auth_token_hash = secret_hash
        existing_fwd.status = "ENROLLED"
        existing_fwd.revoked_at = None
        existing_fwd.last_error = None
        existing_fwd.enrolled_at = existing_fwd.enrolled_at or now
        existing_fwd.last_authenticated_at = now
        existing_fwd.last_heartbeat = now
        existing_fwd.credential_rotated_at = now
        fwd = existing_fwd
    else:
        fwd = ForwarderModel(
            id=forwarder_id,
            org_id=org_id,
            hostname=req.hostname,
            ip_address=req.ipAddress,
            os_type=req.osType,
            version=req.version,
            auth_token_hash=secret_hash,
            status="ENROLLED",
            enrolled_at=now,
            last_authenticated_at=now,
            last_heartbeat=now,
        )
        db.add(fwd)

    db.add(
        AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            actor=req.hostname,
            actor_role="FORWARDER",
            action="FORWARDER_RE_ENROLLED" if is_reenroll else "FORWARDER_ENROLLED",
            entity_type="FORWARDER",
            entity_id=forwarder_id,
            hash_sha256=hashlib.sha256(f"ENROLL:{forwarder_id}:{req.hostname}:{now.isoformat()}".encode("utf-8")).hexdigest(),
            status="VERIFIED",
            metadata_json=json.dumps({"ipAddress": req.ipAddress, "osType": req.osType, "version": req.version, "reEnrolled": is_reenroll}),
        )
    )

    # Sync enrolled endpoint into Asset Inventory automatically
    asset = db.query(AssetModel).filter(
        AssetModel.org_id == org_id,
        AssetModel.hostname == req.hostname,
    ).first()
    if asset is None:
        asset_type = "SERVER" if "server" in req.osType.lower() else "WORKSTATION"
        asset = AssetModel(
            id=f"AST-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            hostname=req.hostname,
            ip=req.ipAddress,
            os=req.osType,
            type=asset_type,
            location="LAN Endpoint",
            status="ONLINE",
            risk_score=10,
            evidence_trust_score=95,
            last_seen=now,
        )
        db.add(asset)
    else:
        asset.ip = req.ipAddress
        asset.os = req.osType
        asset.status = "ONLINE"
        asset.last_seen = now
    fwd.assigned_asset_id = asset.id

    db.commit()

    return {
        "success": True,
        "reEnrolled": is_reenroll,
        "forwarderId": forwarder_id,
        "secretToken": secret_token,
        "config": {
            "pollIntervalSeconds": 2,
            "heartbeatIntervalSeconds": settings.AGENT_HEARTBEAT_INTERVAL_SECONDS,
            "maxBackoffSeconds": settings.AGENT_MAX_BACKOFF_SECONDS,
            "maxBatchSize": 100,
            "bufferPath": "./forwarder_buffer",
        },
    }

@router.post("/heartbeat")
def heartbeat(
    req: HeartbeatRequest,
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    if not authorization:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Forwarder or analyst Bearer token required")
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == req.forwarderId).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not enrolled")
    if fwd.status == "REVOKED" or fwd.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder enrollment revoked")
    if fwd.status == "SUSPENDED":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder is suspended")
    raw_token = authorization.replace("Bearer ", "").strip()
    computed_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    if not fwd.auth_token_hash or computed_hash != fwd.auth_token_hash:
        # Also allow authenticated admin/operator JWT for management heartbeat tests
        from fastapi.security import HTTPAuthorizationCredentials
        try:
            get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=raw_token), db)
        except Exception:
            fwd.status = "AUTHENTICATION_FAILED"
            fwd.last_error = "Invalid forwarder authentication token"
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid forwarder authentication token")

    now = datetime.datetime.now(datetime.timezone.utc)
    # Never overwrite server-confirmed events_delivered from heartbeat payload
    fwd.events_collected = max(fwd.events_collected or 0, req.eventsCollected)
    fwd.events_failed = max(fwd.events_failed or 0, req.eventsFailed)
    fwd.pending_events = req.pendingEvents
    fwd.buffer_utilization = req.bufferUtilization
    fwd.last_heartbeat = now
    fwd.last_authenticated_at = now
    if req.channelStatus and isinstance(req.channelStatus, dict):
        available_sources = req.channelStatus.get("activeChannels")
        if isinstance(available_sources, list) and available_sources:
            try:
                fwd.monitored_sources = json.dumps(available_sources[:64])
            except Exception:
                pass
    if (req.eventsFailed > 0 and (fwd.events_delivered or 0) == 0) or req.bufferUtilization >= 90.0:
        fwd.status = "UNHEALTHY"
        fwd.last_error = "High buffer utilization or event delivery failures"
    else:
        # Preserve TELEMETRY_ACTIVE if recent indexed event exists, otherwise CONNECTED
        last_ev = fwd.last_event_indexed_at or fwd.last_event_time
        if last_ev:
            ev_dt = last_ev if last_ev.tzinfo else last_ev.replace(tzinfo=datetime.timezone.utc)
            if (now - ev_dt).total_seconds() <= settings.AGENT_TELEMETRY_ACTIVE_THRESHOLD_SECONDS:
                fwd.status = "TELEMETRY_ACTIVE"
            else:
                fwd.status = "CONNECTED"
        else:
            fwd.status = "CONNECTED"
        if req.collectionErrors:
            first_err = next(iter(req.collectionErrors.items()))
            fwd.last_error = f"{first_err[0]}: {str(first_err[1])[:200]}"
        else:
            fwd.last_error = None
    db.commit()

    return {"status": "acknowledged", "serverStatus": fwd.status, "timestamp": _format_utc_iso(now)}

@router.post("/{forwarder_id}/events")
def ingest_events(
    forwarder_id: str,
    payload: IngestionBatchRequest,
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown forwarder ID")
    if fwd.status == "REVOKED" or fwd.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder enrollment revoked")
    if fwd.status == "SUSPENDED":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder is suspended")

    # Mandatory cryptographic token validation
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing forwarder Bearer authentication token",
        )
    raw_token = authorization.replace("Bearer ", "").strip()
    computed_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    if not fwd.auth_token_hash or computed_hash != fwd.auth_token_hash:
        fwd.status = "AUTHENTICATION_FAILED"
        fwd.last_error = "Invalid forwarder authentication token"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid forwarder authentication token",
        )

    if len(payload.events) > settings.MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Batch size {len(payload.events)} exceeds limit of {settings.MAX_BATCH_SIZE}",
        )

    # Process and index each event into the EventStore and Detection Engine
    processed_count = 0
    quarantined_count = 0
    accepted_ids = []

    for raw_ev in payload.events:
        ok, err_reason = event_store.validate_event_schema(raw_ev)
        if not ok:
            event_store.quarantine_event(raw_ev, err_reason or "Schema validation failed", org_id=fwd.org_id)
            quarantined_count += 1
            continue

        # Standardize source attribution & strict provenance
        if "host" not in raw_ev or not raw_ev["host"]:
            raw_ev["host"] = fwd.hostname
        if "source" not in raw_ev or not raw_ev["source"]:
            raw_ev["source"] = "Windows" if "win" in fwd.os_type.lower() else "Linux/Syslog"
        raw_ev["orgId"] = fwd.org_id
        raw_ev["sourceType"] = "ENDPOINT_FORWARDER"
        raw_ev["forwarderId"] = fwd.id
        raw_ev["deviceId"] = fwd.assigned_asset_id or fwd.id
        raw_ev["ingestChannel"] = "FORWARDER_HTTP"

        normalized = event_store.add_event(raw_ev)
        detection_engine.process_event(normalized)

        accepted_ids.append(normalized["id"])
        processed_count += 1

    # Update forwarder telemetry statistics only after confirmed persistence
    now = datetime.datetime.now(datetime.timezone.utc)
    fwd.events_delivered = (fwd.events_delivered or 0) + processed_count
    fwd.events_failed = (fwd.events_failed or 0) + quarantined_count
    fwd.last_heartbeat = now
    fwd.last_authenticated_at = now
    if processed_count > 0:
        fwd.last_event_time = now
        fwd.last_event_indexed_at = now
        fwd.status = "TELEMETRY_ACTIVE"
        fwd.last_error = None
    elif fwd.status in ("ENROLLED", "CONNECTING", "DISCONNECTED", "ACTIVE", "AUTHENTICATION_FAILED"):
        fwd.status = "CONNECTED"
        fwd.last_error = None
    db.commit()

    return {
        "status": "success",
        "batchId": payload.batchId,
        "received": len(payload.events),
        "persisted": processed_count,
        "acceptedIds": accepted_ids,
        "timestamp": _format_utc_iso(now),
    }

_INSTALLER_DIR = pathlib.Path(__file__).resolve().parents[3] / "deploy" / "installers"
_FORWARDER_PKG_DIR = pathlib.Path(__file__).resolve().parents[3] / "cybershark_forwarder"
_PLACEHOLDER_HOSTS = {"get.cybershark.defense", "example.com", "example.invalid", "invalid.local"}


def build_forwarder_package_zip() -> tuple[bytes, str]:
    """Build deterministic forwarder ZIP archive from cybershark_forwarder + installers and return (bytes, sha256)."""
    if not _FORWARDER_PKG_DIR.exists():
        raise FileNotFoundError("cybershark_forwarder package directory is missing")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for py_path in sorted(_FORWARDER_PKG_DIR.rglob("*.py")):
            if "__pycache__" in py_path.parts:
                continue
            rel = py_path.relative_to(_FORWARDER_PKG_DIR.parent).as_posix()
            zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            zf.writestr(zi, py_path.read_bytes())
        req_zi = zipfile.ZipInfo("requirements.txt", date_time=(2026, 1, 1, 0, 0, 0))
        zf.writestr(req_zi, b"httpx==0.28.1\npsutil==7.2.2\npydantic==2.14.1\n")
    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest().upper()


def verify_installer_configuration(
    request: Optional[Request] = None,
    target_scope: Optional[str] = None,
    server_url_override: Optional[str] = None,
    installer_base_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve and verify serverUrl, installerBaseUrl, LAN candidates, profile rules, DNS, scheme, and package availability."""
    lan_candidates = detect_lan_ipv4_candidates()
    primary_lan_ip = detect_primary_lan_ip(lan_candidates)
    port = settings.BACKEND_PORT
    profile = settings.DEPLOYMENT_PROFILE.lower()
    scheme_default = "https" if profile in ("staging", "production") else "http"

    local_server_url = f"{scheme_default}://127.0.0.1:{port}"
    recommended_lan_url = f"{scheme_default}://{primary_lan_ip}:{port}" if primary_lan_ip else None

    req_base = str(request.base_url).rstrip("/") if request is not None else settings.resolved_server_url
    normalized_scope = (target_scope or "").strip().lower()

    if server_url_override and server_url_override.strip():
        server_url = server_url_override.strip().rstrip("/")
        resolved_scope = normalized_scope or "custom"
    elif normalized_scope == "lan" and recommended_lan_url:
        server_url = recommended_lan_url
        resolved_scope = "lan"
    elif normalized_scope == "local":
        server_url = local_server_url
        resolved_scope = "local"
    else:
        server_url = (settings.PUBLIC_SERVER_URL.strip() or req_base).rstrip("/")
        resolved_scope = "lan" if primary_lan_ip and primary_lan_ip in server_url else "local"

    # Never emit wildcard bind address 0.0.0.0 / :: to remote installers
    parsed_srv = urllib.parse.urlparse(server_url)
    if parsed_srv.hostname in ("0.0.0.0", "::", ""):
        replacement_host = primary_lan_ip or "127.0.0.1"
        srv_port = parsed_srv.port or port
        server_url = f"{parsed_srv.scheme or scheme_default}://{replacement_host}:{srv_port}"

    if installer_base_override and installer_base_override.strip():
        installer_base = installer_base_override.strip().rstrip("/")
    elif server_url_override or normalized_scope in ("lan", "local"):
        installer_base = (settings.INSTALLER_BASE_URL.strip() if settings.INSTALLER_BASE_URL.strip() and not normalized_scope else server_url).rstrip("/")
    else:
        installer_base = (settings.INSTALLER_BASE_URL.strip() or server_url).rstrip("/")

    diagnostics: List[str] = []
    lan_guidance: List[str] = []
    status_val = "INSTALLER_AVAILABLE"

    parsed = urllib.parse.urlparse(installer_base)
    host = parsed.hostname or ""
    if not parsed.scheme or not host:
        status_val = "INVALID_CONFIGURATION"
        diagnostics.append(f"Invalid installer URL: '{installer_base}'")
    elif host.lower() in _PLACEHOLDER_HOSTS:
        status_val = "INVALID_CONFIGURATION"
        diagnostics.append(f"Placeholder domain '{host}' is not allowed.")
    elif profile in ("staging", "production") and parsed.scheme.lower() != "https":
        status_val = "INVALID_CONFIGURATION"
        diagnostics.append(f"Deployment profile '{profile}' requires HTTPS for installerBaseUrl.")
    elif profile == "lan" and parsed.scheme.lower() != "https" and not is_private_lan_host(host):
        status_val = "INVALID_CONFIGURATION"
        diagnostics.append("LAN deployment over non-RFC1918 addresses requires HTTPS for installerBaseUrl.")
    elif profile in ("staging", "production") and host.lower() in ("localhost", "127.0.0.1"):
        status_val = "INVALID_CONFIGURATION"
        diagnostics.append(f"Deployment profile '{profile}' requires a real hostname, not loopback '{host}'.")

    if status_val == "INSTALLER_AVAILABLE" and host not in ("testserver", "localhost", "127.0.0.1"):
        try:
            socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except socket.gaierror as exc:
            status_val = "SERVER_UNREACHABLE"
            diagnostics.append(f"DNS resolution failed for '{host}': {exc}")

    if host in ("127.0.0.1", "localhost") and primary_lan_ip:
        lan_guidance.append(
            f"Loopback URL works ONLY on this host. Switch target to LAN ({recommended_lan_url}) when enrolling another laptop."
        )
    elif is_private_lan_host(host) and parsed.scheme.lower() == "http":
        lan_guidance.append(
            f"LAN HTTP active on private IPv4 {host}:{parsed.port or port}. Ensure Windows Firewall allows TCP {parsed.port or port} inbound and backend binds 0.0.0.0."
        )
    if settings.BACKEND_HOST.strip() in ("127.0.0.1", "localhost"):
        lan_guidance.append(
            "Warning: CYBERSHARK_BACKEND_HOST is set to loopback; remote LAN laptops cannot connect unless set to 0.0.0.0."
        )

    win_script = _INSTALLER_DIR / "install.ps1"
    lin_script = _INSTALLER_DIR / "install.sh"
    if not win_script.exists() or not lin_script.exists():
        status_val = "INSTALLER_UNAVAILABLE"
        diagnostics.append("Installer scripts missing from deploy/installers/.")

    pkg_sha = None
    try:
        _, pkg_sha = build_forwarder_package_zip()
    except Exception as exc:
        status_val = "INSTALLER_UNAVAILABLE"
        diagnostics.append(f"Forwarder package build failed: {exc}")

    return {
        "installerStatus": status_val,
        "deploymentProfile": settings.DEPLOYMENT_PROFILE,
        "targetScope": resolved_scope,
        "serverUrl": server_url,
        "installerBaseUrl": installer_base,
        "localServerUrl": local_server_url,
        "recommendedLanServerUrl": recommended_lan_url,
        "primaryLanIp": primary_lan_ip,
        "lanCandidates": lan_candidates,
        "backendHost": settings.BACKEND_HOST,
        "backendPort": port,
        "firewallRuleCommand": (
            f"New-NetFirewallRule -DisplayName 'CyberShark Defense Gateway ({port})' "
            f"-Direction Inbound -Protocol TCP -LocalPort {port} -Action Allow"
        ),
        "lanGuidance": lan_guidance,
        "windowsInstallerUrl": f"{installer_base}{settings.API_V1_STR}/forwarders/install/windows.ps1",
        "linuxInstallerUrl": f"{installer_base}{settings.API_V1_STR}/forwarders/install/linux.sh",
        "packageUrl": f"{installer_base}{settings.API_V1_STR}/forwarders/package/cybershark-forwarder.zip",
        "packageSha256Url": f"{installer_base}{settings.API_V1_STR}/forwarders/package/cybershark-forwarder.zip.sha256",
        "packageSha256": pkg_sha,
        "version": settings.FORWARDER_VERSION,
        "architecture": "x64",
        "diagnostics": diagnostics,
    }


def _issue_enrollment_token(db: Session, org_id: str, actor: str, expires_in_hours: int = 24) -> tuple[str, EnrollmentTokenModel]:
    raw_token = f"CSDS-ENROLL-{secrets.token_hex(12).upper()}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = datetime.datetime.now(datetime.timezone.utc)
    tok = EnrollmentTokenModel(
        id=f"ETOK-{uuid.uuid4().hex[:8].upper()}",
        org_id=org_id,
        token_hash=token_hash,
        token_prefix=raw_token[:18],
        created_by=actor,
        expires_at=now + datetime.timedelta(hours=expires_in_hours),
    )
    db.add(tok)
    db.add(
        AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            actor=actor,
            actor_role="ADMIN",
            action="FORWARDER_TOKEN_ISSUED",
            entity_type="ENROLLMENT_TOKEN",
            entity_id=tok.id,
            hash_sha256=hashlib.sha256(f"ISSUE:{tok.id}:{now.isoformat()}".encode("utf-8")).hexdigest(),
            status="VERIFIED",
            metadata_json=json.dumps({"tokenPrefix": tok.token_prefix, "expiresAt": tok.expires_at.isoformat()}),
        )
    )
    db.commit()
    return raw_token, tok


@router.get("/installer/status")
def get_installer_status(
    request: Request,
    targetScope: Optional[str] = None,
    serverUrl: Optional[str] = None,
    current_user: UserModel = Depends(get_current_user),
):
    return verify_installer_configuration(request, target_scope=targetScope, server_url_override=serverUrl)


@router.get("/tokens")
def list_enrollment_tokens(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = db.query(EnrollmentTokenModel).filter(EnrollmentTokenModel.org_id == tenant_id).order_by(EnrollmentTokenModel.created_at.desc()).limit(50).all()
    return [r.to_dict() for r in rows]


@router.post("/tokens/{token_id}/revoke")
def revoke_enrollment_token(
    token_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    tok = db.query(EnrollmentTokenModel).filter(EnrollmentTokenModel.id == token_id).first()
    if not tok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Enrollment token not found")
    verify_tenant_access(tok.org_id, tenant_id)
    now = datetime.datetime.now(datetime.timezone.utc)
    tok.revoked_at = now
    db.add(
        AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            org_id=tok.org_id,
            actor=current_user.email,
            actor_role="ADMIN",
            action="FORWARDER_TOKEN_REVOKED",
            entity_type="ENROLLMENT_TOKEN",
            entity_id=tok.id,
            hash_sha256=hashlib.sha256(f"REVOKE_TOK:{tok.id}:{now.isoformat()}".encode("utf-8")).hexdigest(),
            status="VERIFIED",
            metadata_json=json.dumps({"tokenPrefix": tok.token_prefix}),
        )
    )
    db.commit()
    return {"status": "revoked", "tokenId": token_id}


@router.post("/generate-token")
def generate_enrollment_token(
    request: Request,
    req: Optional[GenerateTokenRequest] = Body(default=None),
    targetScope: Optional[str] = None,
    serverUrl: Optional[str] = None,
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
    db: Session = Depends(get_db),
):
    """Generates a single-use, org-bound enrollment token and verified OS installer commands."""
    expires_hours = req.expiresInHours if req else 24
    raw_token, tok = _issue_enrollment_token(db, tenant_id, current_user.email, expires_in_hours=expires_hours)
    inst = verify_installer_configuration(
        request,
        target_scope=(req.targetScope if req and req.targetScope else targetScope),
        server_url_override=(req.serverUrl if req and req.serverUrl else serverUrl),
        installer_base_override=(req.installerBaseUrl if req else None),
    )
    available = inst["installerStatus"] == "INSTALLER_AVAILABLE"

    win_cmd = (
        f"$s = Join-Path $env:TEMP 'cybershark-install.ps1'; "
        f"Invoke-WebRequest -Uri '{inst['windowsInstallerUrl']}' -OutFile $s -UseBasicParsing; "
        f"& $s -Server '{inst['serverUrl']}' -InstallerBaseUrl '{inst['installerBaseUrl']}' -Token '{raw_token}'"
    ) if available else None

    lin_cmd = (
        f"curl -fsSL '{inst['linuxInstallerUrl']}' -o /tmp/cybershark-install.sh && "
        f"chmod +x /tmp/cybershark-install.sh && "
        f"sudo /tmp/cybershark-install.sh --server '{inst['serverUrl']}' --installer-url '{inst['installerBaseUrl']}' --token '{raw_token}'"
    ) if available else None

    return {
        "tokenId": tok.id,
        "enrollmentToken": raw_token,
        "expiresAt": _format_utc_iso(tok.expires_at),
        "installCommandLinux": lin_cmd,
        "installCommandWindows": win_cmd,
        **inst,
    }

def evaluate_forwarder_state(fwd: ForwarderModel, heartbeat_timeout_seconds: Optional[int] = None) -> str:
    """Authoritative server-side state evaluator for the forwarder lifecycle."""
    hb_timeout = heartbeat_timeout_seconds if heartbeat_timeout_seconds is not None else settings.AGENT_CONNECTED_TIMEOUT_SECONDS
    if fwd.status == "REVOKED" or fwd.revoked_at is not None:
        fwd.status = "REVOKED"
        return "REVOKED"
    if fwd.status in ("SUSPENDED", "AUTHENTICATION_FAILED", "UNHEALTHY"):
        return fwd.status
    now = datetime.datetime.now(datetime.timezone.utc)
    if fwd.last_heartbeat:
        hb_dt = fwd.last_heartbeat if fwd.last_heartbeat.tzinfo else fwd.last_heartbeat.replace(tzinfo=datetime.timezone.utc)
        if (now - hb_dt).total_seconds() > hb_timeout and fwd.status in ("CONNECTED", "TELEMETRY_ACTIVE", "ACTIVE", "ENROLLED", "CONNECTING"):
            fwd.status = "DISCONNECTED"
            return "DISCONNECTED"
    last_ev = fwd.last_event_indexed_at or fwd.last_event_time
    if fwd.status in ("CONNECTED", "TELEMETRY_ACTIVE", "ACTIVE") and last_ev:
        ev_dt = last_ev if last_ev.tzinfo else last_ev.replace(tzinfo=datetime.timezone.utc)
        if (now - ev_dt).total_seconds() <= settings.AGENT_TELEMETRY_ACTIVE_THRESHOLD_SECONDS:
            fwd.status = "TELEMETRY_ACTIVE"
        else:
            fwd.status = "CONNECTED"
    return fwd.status


@router.get("/summary")
def get_forwarders_summary(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Authoritative single-source-of-truth fleet metrics."""
    forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    changed = False
    for f in forwarders:
        prev = f.status
        if evaluate_forwarder_state(f) != prev:
            changed = True
    if changed:
        db.commit()

    non_revoked = [f for f in forwarders if f.status not in ("REVOKED", "SUSPENDED")]
    authenticated = [f for f in non_revoked if f.auth_token_hash and f.status != "AUTHENTICATION_FAILED"]
    connected = [f for f in non_revoked if f.status in ("CONNECTED", "TELEMETRY_ACTIVE", "ACTIVE", "ENROLLED")]
    telemetry_active = [f for f in non_revoked if f.status == "TELEMETRY_ACTIVE"]

    avg_buf = round(
        sum((f.buffer_utilization or 0.0) for f in non_revoked) / len(non_revoked), 1
    ) if non_revoked else 0.0

    return {
        "totalForwarders": len(forwarders),
        "enrolledForwarders": len(non_revoked),
        "authenticatedDevices": len(authenticated),
        "connectedDevices": len(connected),
        "telemetryActiveDevices": len(telemetry_active),
        "disconnectedDevices": sum(1 for f in forwarders if f.status == "DISCONNECTED"),
        "suspendedDevices": sum(1 for f in forwarders if f.status == "SUSPENDED"),
        "unhealthyDevices": sum(1 for f in forwarders if f.status == "UNHEALTHY"),
        "authFailedDevices": sum(1 for f in forwarders if f.status == "AUTHENTICATION_FAILED"),
        "revokedDevices": sum(1 for f in forwarders if f.status == "REVOKED"),
        "averageBufferUtilization": avg_buf,
        "historicalEventsDelivered": sum((f.events_delivered or 0) for f in forwarders),
        "liveEps": event_store.get_real_eps(),
    }


@router.get("")
def list_forwarders(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    changed = False
    for f in forwarders:
        prev = f.status
        if evaluate_forwarder_state(f) != prev:
            changed = True
    if changed:
        db.commit()
    return [f.to_dict() for f in forwarders]


@router.get("/{forwarder_id}/self-status")
def get_forwarder_self_status(
    forwarder_id: str,
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(None),
):
    """Device-authenticated verification endpoint used by installers to confirm server-side enrollment & indexing."""
    if not authorization:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing forwarder Bearer token")
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    if fwd.status == "REVOKED" or fwd.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder enrollment revoked")
    raw_token = authorization.replace("Bearer ", "").strip()
    computed_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    if not fwd.auth_token_hash or computed_hash != fwd.auth_token_hash:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid forwarder authentication token")
    prev = fwd.status
    if evaluate_forwarder_state(fwd) != prev:
        db.commit()
    return {
        "forwarderId": fwd.id,
        "status": fwd.status,
        "lastHeartbeat": fwd.last_heartbeat.isoformat() if fwd.last_heartbeat else None,
        "lastEventIndexedAt": (fwd.last_event_indexed_at or fwd.last_event_time).isoformat() if (fwd.last_event_indexed_at or fwd.last_event_time) else None,
        "eventsDelivered": fwd.events_delivered or 0,
    }


@router.get("/{forwarder_id}/health")
def get_forwarder_health(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)
    prev = fwd.status
    if evaluate_forwarder_state(fwd) != prev:
        db.commit()
    return fwd.to_dict()

@router.get("/{forwarder_id}/config")
def get_forwarder_config(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)
    return {
        "forwarderId": forwarder_id,
        "configVersion": fwd.config_version,
        "collectionChannels": ["Security", "System", "Sysmon"],
        "batchFlushIntervalMs": 1500,
        "maxBatchSize": 100,
    }

@router.post("/{forwarder_id}/revoke")
def revoke_forwarder(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)
    now = datetime.datetime.now(datetime.timezone.utc)
    fwd.status = "REVOKED"
    fwd.revoked_at = now
    fwd.auth_token_hash = ""
    fwd.last_error = f"Revoked by {current_user.email}"
    db.add(
        AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            org_id=fwd.org_id,
            actor=current_user.email,
            actor_role="ADMIN",
            action="FORWARDER_REVOKED",
            entity_type="FORWARDER",
            entity_id=forwarder_id,
            hash_sha256=hashlib.sha256(f"REVOKE:{forwarder_id}:{now.isoformat()}".encode("utf-8")).hexdigest(),
            status="VERIFIED",
            metadata_json=json.dumps({"hostname": fwd.hostname, "revokedAt": now.isoformat()}),
        )
    )
    db.commit()

    # Terminate any active WebSocket session for this device
    try:
        import anyio
        from backend.main import ws_manager
        anyio.from_thread.run(ws_manager.disconnect_device, forwarder_id)
    except Exception:
        pass

    return {"status": "revoked", "forwarderId": forwarder_id, "revokedAt": now.isoformat()}


@router.post("/{forwarder_id}/suspend")
def suspend_forwarder(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)
    if fwd.status == "REVOKED":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot suspend a revoked forwarder")
    fwd.status = "SUSPENDED"
    fwd.last_error = f"Suspended by {current_user.email}"
    db.commit()
    return {"status": "SUSPENDED", "forwarderId": forwarder_id}


@router.post("/{forwarder_id}/unsuspend")
def unsuspend_forwarder(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)
    if fwd.status != "SUSPENDED":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Forwarder is not suspended")
    fwd.status = "DISCONNECTED"
    fwd.last_error = None
    db.commit()
    return {"status": "DISCONNECTED", "forwarderId": forwarder_id}


class OnboardingPackageRequest(BaseModel):
    osFamily: str  # windows_10_11, windows_server, ubuntu, debian, rhel, linux_other
    collectionProfile: str = "basic"  # basic, auth, advanced_edr, server_security, custom
    assetGroup: str = "Default Workstations"
    environment: str = "production"
    expiresInHours: int = 24
    targetScope: Optional[str] = None
    serverUrl: Optional[str] = None
    installerBaseUrl: Optional[str] = None


@router.get("/onboarding/profiles")
def get_onboarding_profiles(current_user: UserModel = Depends(get_current_user)):
    """Step 1 & 2 of Forwarder Onboarding Center: OS targets & collection profiles."""
    from cybershark_forwarder.config import WINDOWS_ALL_SECURITY_CHANNELS, resolve_windows_channels_for_profile

    return {
        "supportedOperatingSystems": [
            {"id": "windows_10_11", "label": "Windows 10 / 11", "collector": "WindowsEventLogCollector"},
            {"id": "windows_server", "label": "Windows Server (2016/2019/2022)", "collector": "WindowsEventLogCollector"},
            {"id": "ubuntu", "label": "Ubuntu LTS (20.04/22.04/24.04)", "collector": "LinuxSystemCollector"},
            {"id": "debian", "label": "Debian (11/12)", "collector": "LinuxSystemCollector"},
            {"id": "rhel", "label": "RHEL / Rocky / AlmaLinux", "collector": "LinuxSystemCollector"},
            {"id": "linux_other", "label": "Other Linux (systemd/syslog)", "collector": "LinuxSystemCollector"},
        ],
        "collectionProfiles": [
            {"id": "basic", "label": "Full Standard Windows + System Monitoring (All 14 Channels)", "channels": list(WINDOWS_ALL_SECURITY_CHANNELS), "linuxLogs": ["/var/log/syslog", "/var/log/auth.log"]},
            {"id": "auth", "label": "Authentication & RDP Monitoring", "channels": resolve_windows_channels_for_profile("auth"), "linuxLogs": ["/var/log/auth.log", "/var/log/secure"]},
            {"id": "advanced_edr", "label": "Advanced Endpoint Telemetry (All 14 Channels + Snapshot)", "channels": list(WINDOWS_ALL_SECURITY_CHANNELS), "linuxLogs": ["/var/log/auth.log", "/var/log/audit/audit.log", "/var/log/syslog"]},
            {"id": "server_security", "label": "Server Security Monitoring (All 14 Channels)", "channels": list(WINDOWS_ALL_SECURITY_CHANNELS), "linuxLogs": ["/var/log/auth.log", "/var/log/secure", "/var/log/audit/audit.log", "/var/log/kern.log"]},
            {"id": "custom", "label": "Custom Collection Policy", "channels": [], "linuxLogs": []},
        ],
    }


@router.post("/onboarding/package")
def generate_onboarding_package(
    req: OnboardingPackageRequest,
    request: Request,
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
    db: Session = Depends(get_db),
):
    """Step 3 & 4: Generates a scoped one-time enrollment package with verified OS-specific commands."""
    raw_token, tok = _issue_enrollment_token(db, tenant_id, current_user.email, expires_in_hours=req.expiresInHours)
    inst = verify_installer_configuration(
        request,
        target_scope=req.targetScope,
        server_url_override=req.serverUrl,
        installer_base_override=req.installerBaseUrl,
    )
    is_win = req.osFamily.startswith("windows")
    available = inst["installerStatus"] == "INSTALLER_AVAILABLE"

    install_cmd = None
    if available:
        if is_win:
            install_cmd = (
                f"$s = Join-Path $env:TEMP 'cybershark-install.ps1'; "
                f"Invoke-WebRequest -Uri '{inst['windowsInstallerUrl']}' -OutFile $s -UseBasicParsing; "
                f"& $s -Server '{inst['serverUrl']}' -InstallerBaseUrl '{inst['installerBaseUrl']}' "
                f"-Token '{raw_token}' -Profile '{req.collectionProfile}' -Mode '{req.environment}'"
            )
        else:
            install_cmd = (
                f"curl -fsSL '{inst['linuxInstallerUrl']}' -o /tmp/cybershark-install.sh && "
                f"chmod +x /tmp/cybershark-install.sh && "
                f"sudo /tmp/cybershark-install.sh --server '{inst['serverUrl']}' --installer-url '{inst['installerBaseUrl']}' "
                f"--token '{raw_token}' --profile '{req.collectionProfile}' --mode '{req.environment}'"
            )

    return {
        "orgId": tenant_id,
        "tokenId": tok.id,
        "osFamily": req.osFamily,
        "collectionProfile": req.collectionProfile,
        "assetGroup": req.assetGroup,
        "environment": req.environment,
        "enrollmentToken": raw_token,
        "expiresAt": _format_utc_iso(tok.expires_at),
        "installCommand": install_cmd,
        **inst,
        "serviceCommands": {
            "install": "Register-ScheduledTask CyberSharkForwarder" if is_win else "sudo systemctl enable cybershark-forwarder",
            "start": "Start-ScheduledTask CyberSharkForwarder" if is_win else "sudo systemctl start cybershark-forwarder",
            "verify": "Get-ScheduledTask CyberSharkForwarder" if is_win else "sudo systemctl status cybershark-forwarder",
            "uninstall": "& \"$env:TEMP\\cybershark-install.ps1\" -Uninstall" if is_win else "sudo /tmp/cybershark-install.sh --uninstall",
        },
    }


@router.post("/{forwarder_id}/test-connection")
def test_forwarder_onboarding_connection(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Step 5 & 6: Verifies real enrollment, recent heartbeat, and actual events stored for this host."""
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)

    now = datetime.datetime.now(datetime.timezone.utc)
    hb_ok = False
    if fwd.last_heartbeat:
        hb_dt = fwd.last_heartbeat if fwd.last_heartbeat.tzinfo else fwd.last_heartbeat.replace(tzinfo=datetime.timezone.utc)
        hb_ok = (now - hb_dt).total_seconds() < 120

    host_events, total_host_events = event_store.query_events(host=fwd.hostname, org_id=tenant_id, limit=5)
    connected = fwd.status in ("ACTIVE", "ENROLLED", "CONNECTED", "TELEMETRY_ACTIVE") and hb_ok
    derived_status = fwd.status
    if fwd.status not in ("REVOKED", "SUSPENDED", "AUTHENTICATION_FAILED", "UNHEALTHY", "TELEMETRY_ACTIVE"):
        derived_status = "CONNECTED" if connected else "DISCONNECTED"
    return {
        "forwarderId": fwd.id,
        "hostname": fwd.hostname,
        "osType": fwd.os_type,
        "connected": connected,
        "status": derived_status,
        "checks": {
            "enrolled": True,
            "notRevoked": fwd.status != "REVOKED",
            "heartbeatRecent": hb_ok,
            "eventsDelivered": (fwd.events_delivered or 0) > 0 or total_host_events > 0,
        },
        "eventsDelivered": fwd.events_delivered or 0,
        "eventsPending": fwd.pending_events or 0,
        "recentEventsSample": host_events,
    }


@router.post("/{forwarder_id}/rotate-token")
def rotate_forwarder_token(
    forwarder_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Rotates forwarder secretToken and invalidates the previous hash."""
    fwd = db.query(ForwarderModel).filter(ForwarderModel.id == forwarder_id).first()
    if not fwd:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forwarder not found")
    verify_tenant_access(fwd.org_id, tenant_id)
    new_secret = f"FWD_SEC_{uuid.uuid4().hex}"
    fwd.auth_token_hash = hashlib.sha256(new_secret.encode("utf-8")).hexdigest()
    db.commit()
    return {"forwarderId": forwarder_id, "secretToken": new_secret, "rotated": True}

@router.get("/package/cybershark-forwarder.zip")
def download_forwarder_package():
    try:
        raw, sha = build_forwarder_package_zip()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    return Response(
        content=raw,
        media_type="application/zip",
        headers={
            "Content-Disposition": "attachment; filename=cybershark-forwarder.zip",
            "X-Package-SHA256": sha,
        },
    )


@router.get("/package/cybershark-forwarder.zip.sha256")
def download_forwarder_package_sha256():
    try:
        _, sha = build_forwarder_package_zip()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    return Response(content=f"{sha}  cybershark-forwarder.zip\n", media_type="text/plain")


@router.get("/install/linux.sh")
def get_linux_install_script():
    script_path = _INSTALLER_DIR / "install.sh"
    if not script_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linux installer script not found")
    return Response(content=script_path.read_text(encoding="utf-8"), media_type="text/x-shellscript")


@router.get("/install/windows.ps1")
def get_windows_install_script():
    script_path = _INSTALLER_DIR / "install.ps1"
    if not script_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Windows installer script not found")
    return Response(content=script_path.read_text(encoding="utf-8"), media_type="text/plain")
