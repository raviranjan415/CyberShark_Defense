import datetime
import json
import uuid
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import AssetModel, ForwarderModel, UserModel
from backend.api.deps import get_current_user, require_permission, get_current_tenant_id, verify_tenant_access
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory import inventory_registry, sanitize_engine_brand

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
def get_assets(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    assets = db.query(AssetModel).filter(AssetModel.org_id == tenant_id).all()
    return [a.to_dict() for a in assets]


def _resolve_engine_agent_id(db: Session, asset_id: str, tenant_id: str) -> tuple[Optional[AssetModel], str]:
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if asset:
        verify_tenant_access(asset.org_id, tenant_id)
        fwd = db.query(ForwarderModel).filter(
            ForwarderModel.org_id == tenant_id,
            (ForwarderModel.assigned_asset_id == asset.id) | (ForwarderModel.hostname == asset.hostname),
        ).first()
        if fwd and fwd.id.isdigit():
            return asset, fwd.id
        return asset, (asset.id if asset.id.isdigit() else asset.hostname)
    return None, asset_id


@router.get("/inventory/modules")
def list_inventory_modules(current_user: UserModel = Depends(get_current_user)):
    """List pluggable CyberShark Inventory modules registered in `backend/inventory/`."""
    return {
        "modules": inventory_registry.list_descriptors(),
        "total": len(inventory_registry.list_descriptors()),
    }


@router.get("/{asset_id}/inventory")
async def get_asset_live_inventory(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Collect live Syscollector/custom inventory modules and compute dynamic asset criticality."""
    asset, resolved_agent_id = _resolve_engine_agent_id(db, asset_id, tenant_id)
    modules_data = await inventory_registry.collect_all(resolved_agent_id)
    core = modules_data.get("core-endpoint-hygiene", {})
    engine_connected = bool(core.get("engine_connected"))
    engine_error = core.get("engine_error")

    base_risk = asset.risk_score if asset and asset.risk_score is not None else 10
    exposed_ports = (core.get("summary") or {}).get("exposedRiskPorts", [])
    dynamic_risk = min(100, base_risk + (len(exposed_ports) * 15))
    criticality = (
        "CRITICAL" if dynamic_risk >= 75 else
        ("HIGH" if dynamic_risk >= 50 else ("MEDIUM" if dynamic_risk >= 25 else "LOW"))
    )

    if asset and engine_connected:
        if core.get("ports"):
            mapped_ports = []
            for p in core["ports"][:50]:
                loc = p.get("local") if isinstance(p.get("local"), dict) else {}
                port_val = loc.get("port") or p.get("port")
                if port_val is not None:
                    mapped_ports.append({
                        "port": port_val,
                        "protocol": str(p.get("protocol") or "tcp").upper(),
                        "service": str(p.get("process") or p.get("state") or "listening"),
                        "state": str(p.get("state") or "OPEN").upper(),
                    })
            if mapped_ports:
                asset.open_ports = json.dumps(mapped_ports)
        asset.risk_score = dynamic_risk
        asset.last_seen = datetime.datetime.now(datetime.timezone.utc)
        db.commit()

    return {
        "assetId": asset.id if asset else asset_id,
        "agentId": resolved_agent_id,
        "hostname": asset.hostname if asset else asset_id,
        "engine_connected": engine_connected,
        "engine_error": engine_error,
        "computedRiskScore": dynamic_risk,
        "dynamicCriticality": criticality,
        "inventory": core,
        "modules": modules_data,
    }


@router.get("/{asset_id}/fim")
async def get_asset_fim_records(
    asset_id: str,
    limit: int = 200,
    offset: int = 0,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Fetch live File Integrity Monitoring (FIM) records for an asset."""
    asset, resolved_agent_id = _resolve_engine_agent_id(db, asset_id, tenant_id)
    try:
        res = await wazuh_client.get_syscheck_files(resolved_agent_id, limit=limit, offset=offset, search=search)
        data = res.get("data") or {}
        items = data.get("affected_items", [])
        records = [
            {
                "path": item.get("file") or item.get("path"),
                "type": item.get("type") or "file",
                "size": item.get("size"),
                "md5": item.get("md5"),
                "sha1": item.get("sha1"),
                "sha256": item.get("sha256"),
                "owner": item.get("uname") or item.get("uid"),
                "group": item.get("gname") or item.get("gid"),
                "permissions": item.get("perm"),
                "modifiedAt": item.get("mtime") or item.get("date"),
                "changes": item.get("changes") or item.get("attributes"),
            }
            for item in items
        ]
        return {
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "engine_connected": True,
            "engine_error": None,
            "total": data.get("total_affected_items", len(records)),
            "records": records,
        }
    except Exception as exc:
        return {
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "engine_connected": False,
            "engine_error": sanitize_engine_brand(exc),
            "total": 0,
            "records": [],
        }


@router.post("/{asset_id}/fim/scan")
async def trigger_asset_fim_scan(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Trigger on-demand File Integrity Monitoring scan on the target endpoint."""
    asset, resolved_agent_id = _resolve_engine_agent_id(db, asset_id, tenant_id)
    try:
        res = await wazuh_client.run_syscheck_scan([resolved_agent_id])
        log_audit_event(
            db,
            actor=current_user.name or current_user.email,
            actor_role=current_user.role,
            action="ASSET_FIM_SCAN_TRIGGERED",
            entity_type="ASSET",
            entity_id=asset.id if asset else resolved_agent_id,
            org_id=tenant_id,
            metadata={"agentId": resolved_agent_id},
        )
        return {
            "triggered": True,
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "engine_connected": True,
            "engine_error": None,
            "data": res.get("data"),
        }
    except Exception as exc:
        return {
            "triggered": False,
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "engine_connected": False,
            "engine_error": sanitize_engine_brand(exc),
        }

@router.get("/{asset_id}")
def get_asset_by_id(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_access(asset.org_id, tenant_id)
    return asset.to_dict()


@router.post("/{asset_id}/sca")
def run_security_configuration_assessment(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Security Configuration Assessment (SCA): evaluates CIS/hardening baseline checks against asset posture."""
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_access(asset.org_id, tenant_id)

    raw_open_ports = json.loads(asset.open_ports or "[]")
    open_ports = [p.get("port") if isinstance(p, dict) else p for p in raw_open_ports]
    insecure_ports = {21: "FTP", 23: "Telnet", 445: "SMB Exposed", 3389: "RDP Exposed"}
    checks = [
        {
            "checkId": "CIS-NET-01",
            "title": "Disable insecure cleartext services (Telnet/23, FTP/21)",
            "passed": not any(p in open_ports for p in (21, 23)),
            "severity": "HIGH",
        },
        {
            "checkId": "CIS-NET-02",
            "title": "Restrict administrative remote access ports (RDP/3389, SMB/445)",
            "passed": not any(p in open_ports for p in (445, 3389)),
            "severity": "MEDIUM",
        },
        {
            "checkId": "CIS-TEL-01",
            "title": "Endpoint telemetry trust score >= 80",
            "passed": (asset.evidence_trust_score or 0) >= 80,
            "severity": "HIGH",
        },
        {
            "checkId": "CIS-STAT-01",
            "title": "Endpoint operational status healthy (ONLINE)",
            "passed": (asset.status or "").upper() == "ONLINE",
            "severity": "MEDIUM",
        },
    ]
    passed_count = sum(1 for c in checks if c["passed"])
    score = round((passed_count / len(checks)) * 100, 1)
    log_audit_event(
        db=db,
        actor=current_user.name,
        actor_role=current_user.role,
        action="ASSET_SCA_EXECUTED",
        entity_type="ASSET",
        entity_id=asset.id,
        org_id=tenant_id,
        metadata={"score": score, "passed": passed_count, "total": len(checks)},
    )
    return {
        "assetId": asset.id,
        "hostname": asset.hostname,
        "framework": "CyberShark CIS-Aligned Baseline v1.0",
        "complianceScore": score,
        "passedChecks": passed_count,
        "totalChecks": len(checks),
        "checks": checks,
        "failedPortsDetected": [f"{p} ({insecure_ports[p]})" for p in open_ports if p in insecure_ports],
    }

@router.post("", status_code=status.HTTP_201_CREATED)
def create_asset(
    req: CreateAssetRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Enrolls and provisions a new monitored device.
    Authorized for: Super Admin, L3 Analyst, L2 Analyst, L1 Analyst, and authorized Users.
    """
    clean_hostname = req.hostname.strip()
    clean_ip = req.ip.strip()

    # Check if hostname already registered
    existing = db.query(AssetModel).filter(
        AssetModel.org_id == tenant_id,
        (AssetModel.hostname == clean_hostname) | (AssetModel.ip == clean_ip),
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
        org_id=tenant_id,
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
            actor=current_user.name or current_user.email or current_user.id,
            actor_role=current_user.role,
            action="ASSET_ENROLL",
            entity_type="ASSET",
            entity_id=new_asset.id,
            status="VERIFIED",
            org_id=tenant_id,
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
    tenant_id: str = Depends(get_current_tenant_id),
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
    verify_tenant_access(asset.org_id, tenant_id)

    deleted_id = asset.id
    deleted_hostname = asset.hostname
    deleted_ip = asset.ip

    db.delete(asset)
    db.commit()

    # Log to cryptographic audit ledger
    try:
        log_audit_event(
            db,
            actor=current_user.name or current_user.email or current_user.id,
            actor_role=current_user.role,
            action="ASSET_REMOVE",
            entity_type="ASSET",
            entity_id=deleted_id,
            status="VERIFIED",
            org_id=tenant_id,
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
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Updates device status, risk score, location, or metadata."""
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_access(asset.org_id, tenant_id)
    before_state = {"status": asset.status, "riskScore": asset.risk_score, "location": asset.location}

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
            actor=current_user.name or current_user.email or current_user.id,
            actor_role=current_user.role,
            action="ASSET_UPDATE",
            entity_type="ASSET",
            entity_id=asset.id,
            status="VERIFIED",
            org_id=tenant_id,
            metadata={"before": before_state, "after": changes},
        )
    except Exception as e:
        print(f"[Assets] Audit log error: {e}")

    return asset.to_dict()


@router.post("/{asset_id}/sca")
def run_security_configuration_assessment(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("INVESTIGATE_INCIDENTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Security Configuration Assessment (SCA): evaluates CIS/hardening baseline checks against asset posture."""
    asset = db.query(AssetModel).filter(
        (AssetModel.id == asset_id) | (AssetModel.hostname == asset_id)
    ).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_access(asset.org_id, tenant_id)

    raw_open_ports = json.loads(asset.open_ports or "[]")
    open_ports = [p.get("port") if isinstance(p, dict) else p for p in raw_open_ports]
    insecure_ports = {21: "FTP", 23: "Telnet", 445: "SMB Exposed", 3389: "RDP Exposed"}
    checks = [
        {
            "checkId": "CIS-NET-01",
            "title": "Disable insecure cleartext services (Telnet/23, FTP/21)",
            "passed": not any(p in open_ports for p in (21, 23)),
            "severity": "HIGH",
        },
        {
            "checkId": "CIS-NET-02",
            "title": "Restrict administrative remote access ports (RDP/3389, SMB/445)",
            "passed": not any(p in open_ports for p in (445, 3389)),
            "severity": "MEDIUM",
        },
        {
            "checkId": "CIS-TEL-01",
            "title": "Endpoint telemetry trust score >= 80",
            "passed": (asset.evidence_trust_score or 0) >= 80,
            "severity": "HIGH",
        },
        {
            "checkId": "CIS-STAT-01",
            "title": "Endpoint operational status healthy (ONLINE)",
            "passed": (asset.status or "").upper() == "ONLINE",
            "severity": "MEDIUM",
        },
    ]
    passed_count = sum(1 for c in checks if c["passed"])
    score = round((passed_count / len(checks)) * 100, 1)
    log_audit_event(
        db=db,
        actor=current_user.name,
        actor_role=current_user.role,
        action="ASSET_SCA_EXECUTED",
        entity_type="ASSET",
        entity_id=asset.id,
        org_id=tenant_id,
        metadata={"score": score, "passed": passed_count, "total": len(checks)},
    )
    return {
        "assetId": asset.id,
        "hostname": asset.hostname,
        "framework": "CyberShark CIS-Aligned Baseline v1.0",
        "complianceScore": score,
        "passedChecks": passed_count,
        "totalChecks": len(checks),
        "checks": checks,
        "failedPortsDetected": [f"{p} ({insecure_ports[p]})" for p in open_ports if p in insecure_ports],
    }
