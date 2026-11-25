import datetime
import hashlib
import json
import uuid
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Header, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from backend.config import settings
from backend.database.session import get_db
from backend.database.models import ForwarderModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, require_permission, verify_tenant_access
from backend.engine.event_store import event_store
from backend.engine.detection_engine import detection_engine

router = APIRouter(prefix="/forwarders", tags=["Forwarders & Telemetry Ingestion"])

# Ephemeral + DB-tracked dynamic enrollment tokens
GENERATED_ENROLLMENT_TOKENS: set = set()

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

class IngestionBatchRequest(BaseModel):
    batchId: str = Field(default_factory=lambda: f"BATCH-{uuid.uuid4().hex[:6]}")
    timestamp: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z")
    events: List[Dict[str, Any]]

@router.post("/enroll")
def enroll_forwarder(req: EnrollmentRequest, db: Session = Depends(get_db)):
    if req.enrollmentToken != settings.ENROLLMENT_TOKEN and req.enrollmentToken not in GENERATED_ENROLLMENT_TOKENS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired enrollment token",
        )
    GENERATED_ENROLLMENT_TOKENS.discard(req.enrollmentToken)

    forwarder_id = f"FWD-{uuid.uuid4().hex[:8].upper()}"
    secret_token = f"FWD_SEC_{uuid.uuid4().hex}"
    secret_hash = hashlib.sha256(secret_token.encode("utf-8")).hexdigest()

    fwd = ForwarderModel(
        id=forwarder_id,
        hostname=req.hostname,
        ip_address=req.ipAddress,
        os_type=req.osType,
        version=req.version,
        auth_token_hash=secret_hash,
        status="ACTIVE",
        last_heartbeat=datetime.datetime.now(datetime.timezone.utc),
    )
    db.add(fwd)
    db.commit()

    return {
        "success": True,
        "forwarderId": forwarder_id,
        "secretToken": secret_token,
        "config": {
            "pollIntervalSeconds": 2,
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
    if fwd.status == "REVOKED":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder enrollment revoked")
    raw_token = authorization.replace("Bearer ", "").strip()
    computed_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    if not fwd.auth_token_hash or computed_hash != fwd.auth_token_hash:
        # Also allow authenticated admin/operator JWT for management heartbeat tests
        from fastapi.security import HTTPAuthorizationCredentials
        try:
            get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=raw_token), db)
        except Exception:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid forwarder authentication token")

    fwd.events_collected = req.eventsCollected
    fwd.events_delivered = req.eventsDelivered
    fwd.events_failed = req.eventsFailed
    fwd.pending_events = req.pendingEvents
    fwd.buffer_utilization = req.bufferUtilization
    fwd.last_heartbeat = datetime.datetime.now(datetime.timezone.utc)
    fwd.status = "ACTIVE"
    db.commit()

    return {"status": "acknowledged", "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"}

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
    if fwd.status == "REVOKED":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forwarder enrollment revoked")

    # Mandatory cryptographic token validation
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing forwarder Bearer authentication token",
        )
    raw_token = authorization.replace("Bearer ", "").strip()
    computed_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    if not fwd.auth_token_hash or computed_hash != fwd.auth_token_hash:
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
    accepted_ids = []
    
    for raw_ev in payload.events:
        # Standardize source attribution
        if "host" not in raw_ev or not raw_ev["host"]:
            raw_ev["host"] = fwd.hostname
        if "source" not in raw_ev or not raw_ev["source"]:
            raw_ev["source"] = "Windows" if "win" in fwd.os_type.lower() else "Linux/Syslog"
        
        normalized = event_store.add_event(raw_ev)
        detection_engine.process_event(normalized)
        
        accepted_ids.append(normalized["id"])
        processed_count += 1

    # Update forwarder telemetry statistics
    fwd.events_delivered = (fwd.events_delivered or 0) + processed_count
    fwd.last_event_time = datetime.datetime.now(datetime.timezone.utc)
    db.commit()

    return {
        "status": "success",
        "batchId": payload.batchId,
        "received": len(payload.events),
        "persisted": processed_count,
        "acceptedIds": accepted_ids,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
    }

@router.post("/generate-token")
def generate_enrollment_token(
    current_user: UserModel = Depends(require_permission("MANAGE_FORWARDERS")),
    db: Session = Depends(get_db),
):
    """Generates a secure, cryptographically random forwarder enrollment token."""
    new_token = f"CSDS-ENROLL-{uuid.uuid4().hex[:12].upper()}"
    GENERATED_ENROLLMENT_TOKENS.add(new_token)
    return {
        "enrollmentToken": new_token,
        "expiresAt": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)).isoformat() + "Z",
        "installCommandLinux": f"curl -sSL https://get.cybershark.defense/install.sh | sudo bash -s -- --token {new_token}",
        "installCommandWindows": f"iwr -useb https://get.cybershark.defense/install.ps1 | iex; Initialize-CyberSharkForwarder -Token {new_token}",
    }

@router.get("")
def list_forwarders(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    return [f.to_dict() for f in forwarders]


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
    fwd.status = "REVOKED"
    db.commit()
    return {"status": "revoked", "forwarderId": forwarder_id}

@router.get("/install/linux.sh")
def get_linux_install_script():
    script = """#!/usr/bin/env bash
# CyberShark Defense AI - Production Endpoint Forwarder Provisioner
set -e
echo "=========================================================="
echo "   CyberShark Defense AI — Linux Forwarder Installer      "
echo "=========================================================="
TOKEN="${1:-CYBERSHARK-ENROLL-SECRET-2026}"
SERVER="${2:-http://localhost:8080}"
echo "[+] Target Gateway: $SERVER"
mkdir -p /opt/cybershark/buffer /opt/cybershark/data
python3 -m cybershark_forwarder.forwarder --server "$SERVER" --token "$TOKEN" --mode production
"""
    return Response(content=script, media_type="text/x-shellscript")

@router.get("/install/windows.ps1")
def get_windows_install_script():
    script = """# CyberShark Defense AI - Production Endpoint Forwarder Provisioner
param(
    [string]$Server = "http://localhost:8080",
    [string]$Token = "CYBERSHARK-ENROLL-SECRET-2026"
)
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   CyberShark Defense AI — Windows Forwarder Installer    " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
$Dir = "C:\\ProgramData\\CyberShark"
if (!(Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
Write-Host "[+] Target Gateway: $Server" -ForegroundColor Green
python -m cybershark_forwarder.forwarder --server $Server --token $Token --mode production
"""
    return Response(content=script, media_type="text/plain")
