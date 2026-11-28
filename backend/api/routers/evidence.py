"""
CyberShark Defense AI — Forensic Evidence & Provenance Router
Provides evidence registration, cryptographic verification, chain-of-custody tracking, and export manifests.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import EvidenceModel, IncidentModel, AssetModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, verify_tenant_access
from backend.dfir.evidence_service import evidence_service
from backend.dfir.graph_service import evidence_graph_service

router = APIRouter(prefix="/evidence", tags=["Forensic Evidence & Provenance"])

class RegisterEvidenceRequest(BaseModel):
    sourceIdentity: str
    sourceType: str
    summary: str
    payload: Any
    caseId: Optional[str] = None
    associatedAssets: Optional[List[str]] = None
    mediaType: str = "application/json"
    classification: str = "RESTRICTED"

class VerifyIntegrityRequest(BaseModel):
    currentPayload: Optional[Any] = None

class WorkingCopyRequest(BaseModel):
    objective: str = "Forensic artifact analysis"

class LegalHoldRequest(BaseModel):
    enabled: bool
    reason: str = "Litigation preservation / regulatory compliance"

class CustodyTransferRequest(BaseModel):
    previousCustodian: str
    newCustodian: str
    notes: str

class ExportManifestRequest(BaseModel):
    evidenceIds: List[str]

@router.get("")
def get_evidence(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    items = db.query(EvidenceModel).filter(EvidenceModel.org_id == tenant_id).all()
    return [i.to_dict() for i in items]

@router.post("")
def register_evidence(
    req: RegisterEvidenceRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    ev = evidence_service.register_evidence(
        db=db,
        org_id=current_user.org_id,
        source_identity=req.sourceIdentity,
        source_type=req.sourceType,
        summary=req.summary,
        payload_data=req.payload,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        case_id=req.caseId,
        associated_assets=req.associatedAssets,
        media_type=req.mediaType,
        classification=req.classification,
    )
    return ev.to_dict()

@router.get("/graph")
def get_evidence_graph(
    caseId: Optional[str] = None,
    minConfidence: float = 0.0,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Returns the evidence-grounded entity graph."""
    if caseId:
        return evidence_graph_service.build_case_graph(db, tenant_id, caseId, minConfidence)

    # Global synthesis (tenant-scoped)
    evidence_items = db.query(EvidenceModel).filter(EvidenceModel.org_id == tenant_id).all()
    assets = db.query(AssetModel).filter(AssetModel.org_id == tenant_id).all()
    incidents = db.query(IncidentModel).filter(IncidentModel.org_id == tenant_id).all()

    nodes = []
    links = []

    for a in assets:
        nodes.append({
            "id": a.id,
            "label": a.hostname,
            "subLabel": a.ip,
            "type": "Endpoint" if a.type == "WORKSTATION" else "Server",
            "riskScore": a.risk_score,
            "trustScore": a.evidence_trust_score,
            "severity": "high" if a.risk_score > 70 else "low",
        })

    import json
    for inc in incidents:
        nodes.append({
            "id": inc.id,
            "label": inc.title[:30] + "...",
            "type": "Incident",
            "severity": inc.severity,
            "trustScore": 95,
        })
        for aid in json.loads(inc.affected_asset_ids or "[]"):
            links.append({
                "source": inc.id,
                "target": aid,
                "relationship": "AFFECTS_ASSET",
                "confidence": 95,
                "supportingEvidenceIds": json.loads(inc.evidence_ids or "[]"),
            })

    for ev in evidence_items:
        nodes.append({
            "id": ev.id,
            "label": ev.id,
            "subLabel": ev.source_type,
            "type": "ForensicEvidence",
            "trustScore": int(ev.trust_score),
            "severity": "critical" if ev.trust_score < 70 or ev.integrity_status == "COMPROMISED" else "info",
        })
        for inc_id in json.loads(ev.associated_incidents or "[]"):
            links.append({
                "source": ev.id,
                "target": inc_id,
                "relationship": "GROUNDS_INCIDENT",
                "confidence": 98,
                "supportingEvidenceIds": [ev.id],
            })

    return {"nodes": nodes, "links": links, "totalNodes": len(nodes), "totalLinks": len(links)}

@router.get("/{evidence_id}")
def get_evidence_by_id(
    evidence_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found")
    verify_tenant_access(ev.org_id, tenant_id)
    return ev.to_dict()

@router.post("/{evidence_id}/verify")
@router.post("/{evidence_id}/verify-integrity")
def verify_evidence_integrity(
    evidence_id: str,
    req: Optional[VerifyIntegrityRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found")

    payload = req.currentPayload if req and req.currentPayload is not None else ev.raw_payload_sample
    verifier = current_user.name if current_user else "System Automated Verifier"
    role = current_user.role if current_user else "SYSTEM"

    res = evidence_service.verify_integrity(db, evidence_id, payload, verifier, role)
    res["verified"] = res.get("isIntegrityIntact", True)
    res["hash"] = ev.content_hash_sha256
    res["trustScore"] = int(ev.trust_score)
    res["status"] = "TAMPER_CHECK_PASSED" if res["verified"] else "INTEGRITY_COMPROMISED"
    return res

@router.post("/{evidence_id}/working-copy")
def create_working_copy(
    evidence_id: str,
    req: WorkingCopyRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    wc = evidence_service.create_working_copy(
        db=db,
        evidence_id=evidence_id,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        objective=req.objective,
    )
    if not wc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source evidence not found.")
    return wc.to_dict()

@router.post("/{evidence_id}/legal-hold")
def set_legal_hold(
    evidence_id: str,
    req: LegalHoldRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    ev = evidence_service.set_legal_hold(
        db=db,
        evidence_id=evidence_id,
        enabled=req.enabled,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        reason=req.reason,
    )
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    return ev.to_dict()

@router.post("/{evidence_id}/transfer")
def transfer_custody(
    evidence_id: str,
    req: CustodyTransferRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    coc = evidence_service.transfer_custody(
        db=db,
        evidence_id=evidence_id,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        previous_custodian=req.previousCustodian,
        new_custodian=req.newCustodian,
        notes=req.notes,
    )
    if not coc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    return coc.to_dict()

@router.post("/export-manifest")
def generate_export_manifest(
    req: ExportManifestRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    manifest = evidence_service.generate_export_manifest(
        db=db,
        evidence_ids=req.evidenceIds,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
    )
    return manifest
