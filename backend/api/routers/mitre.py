"""
CyberShark Defense AI — MITRE ATT&CK Router
Provides ATT&CK catalog navigation, grounded evidence-to-technique mapping, and coverage metrics.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import AlertModel, MITRETechniqueModel, MITREMappingModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id
from backend.config import settings
from backend.dfir.mitre_service import mitre_service
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK Intelligence"])

class MapFindingRequest(BaseModel):
    techniqueId: str
    entityType: Optional[str] = "INCIDENT"
    entityId: Optional[str] = None
    incidentId: Optional[str] = None
    evidenceId: Optional[str] = None
    evidenceRefs: Optional[List[str]] = None
    rationale: Optional[str] = None
    findingDescription: Optional[str] = None
    confidence: Optional[float] = 90.0
    confidenceScore: Optional[float] = None
    detectionContext: Optional[Dict[str, Any]] = None

@router.get("/techniques")
def list_techniques(tactic: Optional[str] = None, db: Session = Depends(get_db)):
    mitre_service.initialize_knowledge_base(db)
    q = db.query(MITRETechniqueModel)
    if tactic:
        q = q.filter(MITRETechniqueModel.tactic == tactic)
    techs = q.all()
    return [t.to_dict() for t in techs]

@router.get("/coverage")
def get_attack_coverage(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    mitre_service.initialize_knowledge_base(db)
    org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
    return mitre_service.get_coverage_metrics(db, org_id)


@router.get("/live-matrix")
async def get_live_mitre_matrix(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Merge CyberShark Engine MITRE catalog with live indexed alert hits and DB detections."""
    mitre_service.initialize_knowledge_base(db)
    hit_counts: Dict[str, int] = {}

    for al in db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all():
        if al.technique_id:
            hit_counts[al.technique_id] = hit_counts.get(al.technique_id, 0) + 1

    indexer_connected = False
    indexer_error = None
    if settings.OPENSEARCH_ENABLED or settings.WAZUH_INDEXER_URL.strip():
        try:
            client = opensearch_service.get_client()
            if client:
                agg_res = opensearch_service.execute_dsl_search(
                    body={
                        "size": 0,
                        "aggs": {"by_mitre": {"terms": {"field": "rule.mitre.id", "size": 200}}},
                    },
                    index="wazuh-alerts-*,cybershark-logs-*",
                )
                indexer_connected = True
                for b in ((agg_res.get("aggregations") or {}).get("by_mitre") or {}).get("buckets", []):
                    tid = str(b.get("key") or "")
                    if tid:
                        hit_counts[tid] = hit_counts.get(tid, 0) + int(b.get("doc_count") or 0)
        except Exception as exc:
            indexer_error = sanitize_engine_brand(exc)

    engine_connected = False
    engine_error = None
    tactics: List[Dict[str, Any]] = []
    techniques: List[Dict[str, Any]] = []
    try:
        tac_res = await wazuh_client.get_mitre_tactics(limit=100)
        tech_res = await wazuh_client.get_mitre_techniques(limit=500)
        engine_connected = True
        tactics = (tac_res.get("data") or {}).get("affected_items", [])
        for t in (tech_res.get("data") or {}).get("affected_items", []):
            ext_id = t.get("external_id") or t.get("id")
            techniques.append({
                "id": ext_id,
                "name": sanitize_engine_brand(t.get("name") or ""),
                "tactics": t.get("tactics") or [],
                "hitCount": hit_counts.get(ext_id, 0),
                "url": t.get("url"),
            })
    except Exception as exc:
        engine_error = sanitize_engine_brand(exc)
        for t in db.query(MITRETechniqueModel).all():
            td = t.to_dict()
            tid = td.get("techniqueId") or td.get("id")
            td["hitCount"] = hit_counts.get(tid, 0)
            techniques.append(td)

    return {
        "orgId": tenant_id,
        "engine_connected": engine_connected,
        "engine_error": engine_error,
        "indexer_connected": indexer_connected,
        "indexer_error": indexer_error,
        "tactics": tactics,
        "techniques": techniques,
        "hitCounts": hit_counts,
    }

@router.post("/mappings")
@router.post("/map")
def map_finding_to_technique(
    req: MapFindingRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    try:
        mitre_service.initialize_knowledge_base(db)
        org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
        validator = current_user.name if current_user else "System Detection Engine"
        
        entity_id = req.entityId or req.incidentId or "INC-UNKNOWN"
        entity_type = req.entityType or ("INCIDENT" if req.incidentId else "FORENSIC_ARTEFACT")
        evidence_refs = req.evidenceRefs or ([req.evidenceId] if req.evidenceId else []) or ["EVD-UNKNOWN"]
        rationale = req.rationale or req.findingDescription or f"Mapped technique {req.techniqueId}"
        confidence = req.confidenceScore if req.confidenceScore is not None else (req.confidence or 90.0)

        mapping = mitre_service.map_finding(
            db=db,
            org_id=org_id,
            technique_id=req.techniqueId,
            entity_type=entity_type,
            entity_id=entity_id,
            evidence_refs=evidence_refs,
            rationale=rationale,
            confidence=confidence,
            validated_by=validator,
        )
        return mapping.to_dict()
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

@router.get("/mappings")
def list_mappings(
    entityId: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
    q = db.query(MITREMappingModel).filter(MITREMappingModel.org_id == org_id)
    if entityId:
        q = q.filter(MITREMappingModel.entity_id == entityId)
    mappings = q.all()
    return [m.to_dict() for m in mappings]
