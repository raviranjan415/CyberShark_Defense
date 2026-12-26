import datetime
import json
import uuid
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import CTIFeedSyncModel, ThreatIntelligenceModel as ThreatIndicatorModel, UserModel
from backend.api.deps import get_current_user, require_permission, get_current_tenant_id, verify_tenant_access
from backend.engine.audit_logger import log_audit_event

router = APIRouter(tags=["Threat Intelligence"])

# Kept only as bootstrap reference if DB table is empty during unit tests
THREAT_INDICATORS: List[Dict[str, Any]] = [
    {
        "id": "THREAT-001",
        "type": "IP",
        "value": "198.51.100.24",
        "name": "Cobalt Strike TeamServer C2 Node",
        "threatActor": "APT-29 (Cozy Bear)",
        "campaign": "Operation GhostNet 2026",
        "confidence": 98,
        "severity": "critical",
    },
    {
        "id": "THREAT-002",
        "type": "HASH_SHA256",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "name": "Obfuscated Stager Payload",
        "threatActor": "FIN7",
        "confidence": 92,
        "severity": "high",
    },
]

class CreateIndicatorRequest(BaseModel):
    indicator: str
    indicatorType: str = "IP"  # IP, DOMAIN, URL, HASH_SHA256
    name: str
    threatActor: Optional[str] = "Unknown"
    campaign: Optional[str] = "Unattributed"
    severity: str = "high"
    confidence: int = 85
    source: str = "SOC Manual Entry"
    description: Optional[str] = ""
    tags: Optional[List[str]] = []
    mitreTechniques: Optional[List[str]] = []

class STIXBundleRequest(BaseModel):
    type: str = "bundle"
    objects: List[Dict[str, Any]]

@router.get("/threats")
@router.get("/threat-intelligence")
def get_threats(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    items = db.query(ThreatIndicatorModel).filter(
        ThreatIndicatorModel.org_id == tenant_id
    ).order_by(ThreatIndicatorModel.last_seen.desc()).all()
    return [i.to_dict() for i in items]

@router.post("/threats", status_code=status.HTTP_201_CREATED)
@router.post("/threat-intelligence", status_code=status.HTTP_201_CREATED)
def create_threat_indicator(
    req: CreateIndicatorRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    tid = f"THREAT-{uuid.uuid4().hex[:6].upper()}"
    now = datetime.datetime.now(datetime.timezone.utc)
    item = ThreatIndicatorModel(
        id=tid,
        org_id=tenant_id,
        indicator=req.indicator.strip(),
        indicator_type=req.indicatorType.upper(),
        name=req.name,
        threat_actor=req.threatActor or "Unknown",
        campaign=req.campaign or "Unattributed",
        severity=req.severity.lower(),
        confidence=max(0, min(100, req.confidence)),
        tags=json.dumps(req.tags or []),
        description=req.description or "",
        first_seen=now,
        last_seen=now,
        mitre_techniques=json.dumps(req.mitreTechniques or []),
        ioc_count=1,
        source=req.source,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    log_audit_event(
        db=db,
        actor=current_user.name,
        actor_role=current_user.role,
        action="THREAT_IOC_CREATED",
        entity_type="THREAT_INDICATOR",
        entity_id=tid,
        org_id=tenant_id,
        metadata={"indicator": item.indicator, "type": item.indicator_type, "orgId": tenant_id},
    )
    return item.to_dict()

@router.post("/threats/import-stix")
@router.post("/threat-intelligence/import-stix")
def import_stix_bundle(
    bundle: STIXBundleRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Imports STIX 2.1 indicator SDOs into the tenant ThreatIndicatorModel catalog."""
    import re
    imported = []
    now = datetime.datetime.now(datetime.timezone.utc)
    for obj in bundle.objects:
        if obj.get("type") != "indicator":
            continue
        pattern = obj.get("pattern", "")
        val_match = re.search(r"'([^']+)'", pattern)
        if not val_match:
            continue
        val = val_match.group(1)
        ind_type = "IP" if "ipv4-addr" in pattern or "ipv6-addr" in pattern else (
            "DOMAIN" if "domain-name" in pattern else (
                "HASH_SHA256" if "file:hashes" in pattern else "URL"
            )
        )
        tid = f"THREAT-{uuid.uuid4().hex[:6].upper()}"
        item = ThreatIndicatorModel(
            id=tid,
            org_id=tenant_id,
            indicator=val,
            indicator_type=ind_type,
            name=obj.get("name", f"STIX Indicator {val}"),
            threat_actor="STIX Feed",
            campaign="STIX 2.1 Import",
            severity="high",
            confidence=int(obj.get("confidence", 80)),
            tags=json.dumps(obj.get("labels", ["STIX-2.1"])),
            description=obj.get("description", pattern),
            first_seen=now,
            last_seen=now,
            mitre_techniques=json.dumps([]),
            ioc_count=1,
            source="STIX 2.1 Bundle",
        )
        db.add(item)
        imported.append(tid)
    db.commit()
    return {"importedCount": len(imported), "importedIds": imported}

class CTIKevSyncRequest(BaseModel):
    limit: int = 100
    sourceUrl: Optional[str] = None
    payloadOverride: Optional[Dict[str, Any]] = None


class CTIEpssSyncRequest(BaseModel):
    cves: Optional[List[str]] = None
    sourceUrl: Optional[str] = None
    payloadOverride: Optional[Dict[str, Any]] = None


class CTITaxiiSyncRequest(BaseModel):
    collectionUrl: str = ""
    stixBundleOverride: Optional[Dict[str, Any]] = None


class CTISigmaFeedRequest(BaseModel):
    yamlDocuments: Optional[List[str]] = None
    feedUrl: Optional[str] = None


@router.get("/threats/cti/status")
@router.get("/threat-intelligence/cti/status")
def get_cti_sync_status(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Return latest continuous Threat Intelligence sync records, LKG fallbacks, and IOC counts."""
    history = (
        db.query(CTIFeedSyncModel)
        .filter(CTIFeedSyncModel.org_id == tenant_id)
        .order_by(CTIFeedSyncModel.synced_at.desc())
        .limit(40)
        .all()
    )
    latest_by_provider: Dict[str, Any] = {}
    for row in history:
        if row.provider not in latest_by_provider:
            latest_by_provider[row.provider] = row.to_dict()
    return {
        "orgId": tenant_id,
        "totalIndicators": db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.org_id == tenant_id).count(),
        "providers": latest_by_provider,
        "history": [r.to_dict() for r in history],
    }


@router.post("/threats/cti/sync/kev")
@router.post("/threat-intelligence/cti/sync/kev")
def trigger_cisa_kev_sync(
    req: Optional[CTIKevSyncRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.cti_sync import CISA_KEV_URL, cti_sync_service

    body = req or CTIKevSyncRequest()
    return cti_sync_service.sync_cisa_kev(
        db,
        org_id=tenant_id,
        limit=body.limit,
        source_url=body.sourceUrl or CISA_KEV_URL,
        payload_override=body.payloadOverride,
        actor=current_user.name or current_user.id,
    )


@router.post("/threats/cti/sync/epss")
@router.post("/threat-intelligence/cti/sync/epss")
def trigger_first_epss_sync(
    req: Optional[CTIEpssSyncRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.cti_sync import FIRST_EPSS_URL, cti_sync_service

    body = req or CTIEpssSyncRequest()
    return cti_sync_service.sync_first_epss(
        db,
        org_id=tenant_id,
        cves=body.cves,
        source_url=body.sourceUrl or FIRST_EPSS_URL,
        payload_override=body.payloadOverride,
        actor=current_user.name or current_user.id,
    )


@router.post("/threats/cti/sync/taxii")
@router.post("/threat-intelligence/cti/sync/taxii")
def trigger_taxii_sync(
    req: CTITaxiiSyncRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.cti_sync import cti_sync_service

    try:
        return cti_sync_service.sync_taxii_stix(
            db,
            org_id=tenant_id,
            collection_url=req.collectionUrl,
            stix_bundle_override=req.stixBundleOverride,
            actor=current_user.name or current_user.id,
        )
    except ValueError as ve:
        raise HTTPException(400, str(ve))


@router.post("/threats/cti/sync/sigma")
@router.post("/threat-intelligence/cti/sync/sigma")
def trigger_quarantined_sigma_ingest(
    req: CTISigmaFeedRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.cti_sync import cti_sync_service

    return cti_sync_service.ingest_sigma_feed_quarantined(
        db,
        org_id=tenant_id,
        yaml_documents=req.yamlDocuments,
        feed_url=req.feedUrl,
        actor=current_user.name or current_user.id,
    )


@router.post("/threats/cti/retromatch")
@router.post("/threat-intelligence/cti/retromatch")
def run_cti_retromatch(
    limit: int = 1000,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from backend.engine.cti_sync import cti_sync_service

    return cti_sync_service.match_retained_events(db, org_id=tenant_id, limit=limit)


@router.get("/threats/{threat_id}")
@router.get("/threat-intelligence/{threat_id}")
def get_threat_by_id(
    threat_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    item = db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.id == threat_id).first()
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    verify_tenant_access(item.org_id, tenant_id)
    return item.to_dict()

@router.delete("/threats/{threat_id}")
@router.delete("/threat-intelligence/{threat_id}")
def delete_threat_indicator(
    threat_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("THREAT_HUNTING")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    item = db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.id == threat_id).first()
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    verify_tenant_access(item.org_id, tenant_id)
    db.delete(item)
    db.commit()
    return {"deleted": True, "id": threat_id}
