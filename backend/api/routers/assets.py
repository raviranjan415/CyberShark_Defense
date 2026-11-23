import datetime
import json
import uuid
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import AssetModel, UserModel
from backend.api.deps import get_current_user, require_permission
from backend.engine.audit_logger import log_audit_event

router = APIRouter(prefix="/assets", tags=["Monitored Assets & Devices"])

class CreateAssetRequest(BaseModel):
    hostname: str
    ip: str
    os: str = "Ubuntu 22.04 LTS"
    type: str = "SERVER"  # SERVER, WORKSTATION, FIREWALL, CLOUD_INSTANCE, DATABASE
    location: str = "Internal HQ"
    macAddress: Optional[str] = "00:50:56:A1:B2:C3"
    tags: Optional[List[str]] = []

class UpdateAssetRequest(BaseModel):
    hostname: Optional[str] = None
    ip: Optional[str] = None
    os: Optional[str] = None
    type: Optional[str] = None
    location: Optional[str] = None
    status: Optional[str] = None  # ONLINE, WARNING, OFFLINE, ISOLATED
    riskScore: Optional[int] = None
    tags: Optional[List[str]] = None

@router.get("")
def get_assets(db: Session = Depends(get_db)):
    assets = db.query(AssetModel).all()
    return [a.to_dict() for a in assets]

@router.get("/{asset_id}")
def get_asset_by_id(asset_id: str, db: Session = Depends(get_db)):
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return asset.to_dict()

@router.post("", status_code=status.HTTP_201_CREATED)
def create_asset(
    req: CreateAssetRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    """
    Enrolls and provisions a new monitored device.
    Authorized for: Super Admin, L3 Analyst, L2 Analyst, L1 Analyst, and authorized Users.
    """
    clean_hostname = req.hostname.strip()
    clean_ip = req.ip.strip()

    # Check if hostname already registered
    existing = db.query(AssetModel).filter(
        (AssetModel.hostname == clean_hostname) | (AssetModel.ip == clean_ip)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Device with hostname '{clean_hostname}' or IP '{clean_ip}' already registered as {existing.id}",
        )

    # Generate sequential or unique Asset ID
    count = db.query(AssetModel).count()
    new_asset_id = f"AST-{count + 1:03d}"
    # Verify uniqueness
    while db.query(AssetModel).filter(AssetModel.id == new_asset_id).first():
        new_asset_id = f"AST-{uuid.uuid4().hex[:4].upper()}"

    now = datetime.datetime.now(datetime.timezone.utc)
    new_asset = AssetModel(
        id=new_asset_id,
        hostname=clean_hostname,
        ip=clean_ip,
        mac_address=req.macAddress or "00:50:56:A1:B2:C3",
        os=req.os.strip(),
        type=req.type.strip().upper(),
        location=req.location.strip(),
        risk_score=15,
        evidence_trust_score=95,
        status="ONLINE",
        open_ports=json.dumps([22, 443]),
        active_services=json.dumps(["ssh", "https"]),
        tags=json.dumps(req.tags or ["monitored", "endpoint"]),
        incident_count=0,
        last_seen=now,
        last_scan=now,
    )

    db.add(new_asset)
    db.commit()
    db.refresh(new_asset)

    # Log to cryptographic audit ledger
    try:
        log_audit_event(
            db,
            actor=current_user.id,
            actor_role=current_user.role,
            action="ASSET_ENROLL",
            entity_type="ASSET",
            entity_id=new_asset.id,
            status="VERIFIED",
            metadata={
                "hostname": clean_hostname,
                "ip": clean_ip,
                "os": req.os,
                "type": req.type,
                "location": req.location,
            },
        )
    except Exception as e:
        print(f"[Assets] Audit log error: {e}")

    return new_asset.to_dict()

@router.delete("/{asset_id}")
def delete_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    """
    Decommissions and removes a monitored device.
    Authorized for: Super Admin, L3 Analyst, L2 Analyst, L1 Analyst, and authorized Users.
    """
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    deleted_id = asset.id
    deleted_hostname = asset.hostname
    deleted_ip = asset.ip

    db.delete(asset)
    db.commit()

    # Log to cryptographic audit ledger
    try:
        log_audit_event(
            db,
            actor=current_user.id,
            actor_role=current_user.role,
            action="ASSET_REMOVE",
            entity_type="ASSET",
            entity_id=deleted_id,
            status="VERIFIED",
            metadata={
                "hostname": deleted_hostname,
                "ip": deleted_ip,
                "decommissionedBy": current_user.name,
            },
        )
    except Exception as e:
        print(f"[Assets] Audit log error: {e}")

    return {
        "status": "decommissioned",
        "assetId": deleted_id,
        "hostname": deleted_hostname,
        "message": f"Device {deleted_hostname} ({deleted_id}) successfully removed from monitoring.",
    }

@router.patch("/{asset_id}")
def update_asset(
    asset_id: str,
    req: UpdateAssetRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    """Updates device status, risk score, location, or metadata."""
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    changes = {}
    if req.hostname is not None:
        asset.hostname = req.hostname.strip()
        changes["hostname"] = asset.hostname
    if req.ip is not None:
        asset.ip = req.ip.strip()
        changes["ip"] = asset.ip
    if req.os is not None:
        asset.os = req.os.strip()
        changes["os"] = asset.os
    if req.type is not None:
        asset.type = req.type.strip().upper()
        changes["type"] = asset.type
    if req.location is not None:
        asset.location = req.location.strip()
        changes["location"] = asset.location
    if req.status is not None:
        asset.status = req.status.strip().upper()
        changes["status"] = asset.status
    if req.riskScore is not None:
        asset.risk_score = req.riskScore
        changes["riskScore"] = asset.risk_score
    if req.tags is not None:
        asset.tags = json.dumps(req.tags)
        changes["tags"] = req.tags

    db.commit()
    db.refresh(asset)

    try:
        log_audit_event(
            db,
            actor=current_user.id,
            actor_role=current_user.role,
            action="ASSET_UPDATE",
            entity_type="ASSET",
            entity_id=asset.id,
            status="VERIFIED",
            metadata={"changes": changes},
        )
    except Exception as e:
        print(f"[Assets] Audit log error: {e}")

    return asset.to_dict()
