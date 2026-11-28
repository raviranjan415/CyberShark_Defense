"""
CyberShark Defense AI — MITRE ATT&CK Router
Provides ATT&CK catalog navigation, grounded evidence-to-technique mapping, and coverage metrics.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import MITRETechniqueModel, MITREMappingModel, UserModel
from backend.api.deps import get_current_user
from backend.dfir.mitre_service import mitre_service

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
