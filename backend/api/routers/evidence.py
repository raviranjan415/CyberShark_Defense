"""
CyberShark Defense AI — Forensic Evidence & Provenance Router
Provides evidence registration, live FIM/Syscollector snapshot capture, SHA-256 verification,
Chain of Custody tracking, attack graph retrieval, and court-ready export manifests.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import EvidenceModel, ChainOfCustodyEntryModel, IncidentModel, AssetModel, UserModel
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


class CaptureFimRequest(BaseModel):
    assetId: str
    caseId: Optional[str] = None
    incidentId: Optional[str] = None
    limit: int = 200
    search: Optional[str] = None


class CaptureInventoryRequest(BaseModel):
    assetId: str
    caseId: Optional[str] = None
    incidentId: Optional[str] = None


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
    return [evidence_service.serialize_evidence(db, i) for i in items]


@router.post("")
def register_evidence(
    req: RegisterEvidenceRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev = evidence_service.register_evidence(
        db=db,
        org_id=tenant_id,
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
    return evidence_service.serialize_evidence(db, ev)


@router.post("/capture/fim")
async def capture_fim_evidence(
    req: CaptureFimRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Snapshot live endpoint FIM file hashes directly onto an Incident as immutable SHA-256 evidence."""
    case_id = req.caseId or req.incidentId
    if case_id:
        inc = db.query(IncidentModel).filter(IncidentModel.id == case_id).first()
        if inc:
            verify_tenant_access(inc.org_id, tenant_id)
    asset = db.query(AssetModel).filter((AssetModel.id == req.assetId) | (AssetModel.hostname == req.assetId)).first()
    if asset:
        verify_tenant_access(asset.org_id, tenant_id)
    return await evidence_service.capture_fim_snapshot(
        db=db,
        org_id=tenant_id,
        asset_id=req.assetId,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        case_id=case_id,
        limit=req.limit,
        search=req.search,
    )


@router.post("/capture/inventory")
async def capture_inventory_evidence(
    req: CaptureInventoryRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Snapshot live Syscollector endpoint inventory directly onto an Incident as immutable SHA-256 evidence."""
    case_id = req.caseId or req.incidentId
    if case_id:
        inc = db.query(IncidentModel).filter(IncidentModel.id == case_id).first()
        if inc:
            verify_tenant_access(inc.org_id, tenant_id)
    asset = db.query(AssetModel).filter((AssetModel.id == req.assetId) | (AssetModel.hostname == req.assetId)).first()
    if asset:
        verify_tenant_access(asset.org_id, tenant_id)
    return await evidence_service.capture_inventory_snapshot(
        db=db,
        org_id=tenant_id,
        asset_id=req.assetId,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        case_id=case_id,
    )


@router.get("/graph")
async def get_evidence_graph(
    caseId: Optional[str] = None,
    incidentId: Optional[str] = None,
    severity: Optional[str] = None,
    startTime: Optional[str] = None,
    endTime: Optional[str] = None,
    minConfidence: float = 0.0,
    includeLive: bool = True,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Returns the correlated evidence & attack graph with CSQL pivot queries and kill-chain timeline."""
    return await evidence_graph_service.build_attack_graph(
        db=db,
        org_id=tenant_id,
        case_id=caseId or incidentId,
        severity=severity,
        start_time=startTime,
        end_time=endTime,
        min_confidence=minConfidence,
        include_live=includeLive,
    )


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
    return evidence_service.serialize_evidence(db, ev)


@router.get("/{evidence_id}/custody")
def get_evidence_custody(
    evidence_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found")
    verify_tenant_access(ev.org_id, tenant_id)
    cocs = (
        db.query(ChainOfCustodyEntryModel)
        .filter(ChainOfCustodyEntryModel.evidence_id == evidence_id)
        .order_by(ChainOfCustodyEntryModel.timestamp.asc())
        .all()
    )
    return {
        "evidenceId": evidence_id,
        "contentHashSha256": ev.content_hash_sha256,
        "integrity_valid": bool(ev.integrity_verified),
        "integrityStatus": ev.integrity_status,
        "chainOfCustody": [c.to_dict() for c in cocs],
    }


@router.post("/{evidence_id}/verify")
@router.post("/{evidence_id}/verify-integrity")
def verify_evidence_integrity(
    evidence_id: str,
    req: Optional[VerifyIntegrityRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found")
    verify_tenant_access(ev.org_id, tenant_id)

    payload = req.currentPayload if req and req.currentPayload is not None else ev.raw_payload_sample
    verifier = current_user.name if current_user else "System Automated Verifier"
    role = current_user.role if current_user else "SYSTEM"

    res = evidence_service.verify_integrity(db, evidence_id, payload, verifier, role)
    db.refresh(ev)
    res["verified"] = res.get("integrity_valid", True)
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
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source evidence not found.")
    verify_tenant_access(ev.org_id, tenant_id)
    wc = evidence_service.create_working_copy(
        db=db,
        evidence_id=evidence_id,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        objective=req.objective,
    )
    return evidence_service.serialize_evidence(db, wc)


@router.post("/{evidence_id}/legal-hold")
def set_legal_hold(
    evidence_id: str,
    req: LegalHoldRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev_existing = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev_existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    verify_tenant_access(ev_existing.org_id, tenant_id)
    ev = evidence_service.set_legal_hold(
        db=db,
        evidence_id=evidence_id,
        enabled=req.enabled,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        reason=req.reason,
    )
    return evidence_service.serialize_evidence(db, ev)


@router.post("/{evidence_id}/transfer")
def transfer_custody(
    evidence_id: str,
    req: CustodyTransferRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ev_existing = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not ev_existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    verify_tenant_access(ev_existing.org_id, tenant_id)
    coc = evidence_service.transfer_custody(
        db=db,
        evidence_id=evidence_id,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        previous_custodian=req.previousCustodian,
        new_custodian=req.newCustodian,
        notes=req.notes,
    )
    return coc.to_dict()


@router.post("/export-manifest")
def generate_export_manifest(
    req: ExportManifestRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    manifest = evidence_service.generate_export_manifest(
        db=db,
        evidence_ids=req.evidenceIds,
        analyst_name=current_user.name or current_user.email,
        analyst_role=current_user.role,
        org_id=tenant_id,
    )
    return manifest
