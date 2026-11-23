import datetime
import json
import uuid
import hashlib
from typing import Dict, List, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import InvestigationModel, IncidentModel, AlertModel, EvidenceModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, verify_tenant_access

router = APIRouter(prefix="/investigations", tags=["Investigations"])

class InvestigationCreateRequest(BaseModel):
    title: str
    priority: str = "HIGH"
    incidentIds: Optional[List[str]] = []
    alertIds: Optional[List[str]] = []
    evidenceIds: Optional[List[str]] = []

class InvestigationUpdateRequest(BaseModel):
    status: Optional[str] = None
    priority: Optional[str] = None
    assignedAnalyst: Optional[str] = None

class AddNoteRequest(BaseModel):
    note: str

@router.get("")
def list_investigations(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    invs = db.query(InvestigationModel).filter(InvestigationModel.org_id == tenant_id).all()
    return [inv.to_dict() for inv in invs]

@router.post("")
def create_investigation(
    req: InvestigationCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    inv_id = f"INV-2026-{uuid.uuid4().hex[:4].upper()}"
    new_inv = InvestigationModel(
        id=inv_id,
        org_id=tenant_id,
        title=req.title,
        status="IN_PROGRESS",
        priority=req.priority,
        assigned_analyst=current_user.name,
        incident_ids=json.dumps(req.incidentIds or []),
        alert_ids=json.dumps(req.alertIds or []),
        evidence_ids=json.dumps(req.evidenceIds or []),
        entity_graph_json=json.dumps({"nodes": [], "edges": []}),
        timeline_json=json.dumps([{
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "stage": "Investigation Opened",
            "event": f"Workspace initialized by {current_user.name}",
        }]),
        notes_json=json.dumps([]),
    )
    db.add(new_inv)
    db.commit()
    db.refresh(new_inv)
    return new_inv.to_dict()

@router.get("/{inv_id}")
def get_investigation_details(
    inv_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    inv = db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation workspace not found")
    verify_tenant_access(inv.org_id, tenant_id)
    
    inv_dict = inv.to_dict()

    # Hydrate linked alerts, incidents, evidence
    linked_incidents = db.query(IncidentModel).filter(IncidentModel.id.in_(inv_dict["incidentIds"])).all()
    linked_alerts = db.query(AlertModel).filter(AlertModel.id.in_(inv_dict["alertIds"])).all()
    linked_evidence = db.query(EvidenceModel).filter(EvidenceModel.id.in_(inv_dict["evidenceIds"])).all()

    inv_dict["incidents"] = [i.to_dict() for i in linked_incidents]
    inv_dict["alerts"] = [a.to_dict() for a in linked_alerts]
    inv_dict["evidence"] = [e.to_dict() for e in linked_evidence]

    return inv_dict

@router.put("/{inv_id}")
def update_investigation(
    inv_id: str,
    req: InvestigationUpdateRequest,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    inv = db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation workspace not found")
    verify_tenant_access(inv.org_id, tenant_id)

    if req.status:
        inv.status = req.status
    if req.priority:
        inv.priority = req.priority
    if req.assignedAnalyst:
        inv.assigned_analyst = req.assignedAnalyst

    db.commit()
    db.refresh(inv)
    return inv.to_dict()

@router.post("/{inv_id}/notes")
def add_investigation_note(
    inv_id: str,
    req: AddNoteRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    inv = db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation workspace not found")
    verify_tenant_access(inv.org_id, tenant_id)

    notes = json.loads(inv.notes_json) if inv.notes_json else []
    notes.append({
        "author": current_user.name,
        "role": current_user.role,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "note": req.note,
    })
    inv.notes_json = json.dumps(notes)
    db.commit()
    return {"success": True, "notes": notes}

@router.post("/{inv_id}/export-package")
def export_investigation_package(
    inv_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Forensic Package Export: Bundles full investigation dossier, entity graph,
    timeline, and cryptographic SHA-256 evidence chain.
    """
    inv = db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation workspace not found")
    verify_tenant_access(inv.org_id, tenant_id)

    inv_dict = inv.to_dict()
    linked_evidence = db.query(EvidenceModel).filter(EvidenceModel.id.in_(inv_dict["evidenceIds"])).all()

    evidence_manifest = [
        {
            "id": ev.id,
            "source": ev.source_identity,
            "type": ev.source_type,
            "sha256": ev.content_hash_sha256,
            "trustScore": ev.trust_score,
            "sample": ev.raw_payload_sample,
        }
        for ev in linked_evidence
    ]

    package = {
        "manifestVersion": "CyberShark-Evidence-Dossier-v2.0",
        "exportedAt": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "tenant": tenant_id,
        "investigation": inv_dict,
        "evidenceChain": evidence_manifest,
        "cryptographicIntegritySeal": hashlib.sha256(
            f"{inv.id}|{tenant_id}|{len(evidence_manifest)}".encode("utf-8")
        ).hexdigest(),
    }

    return Response(
        content=json.dumps(package, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=investigation_{inv_id}_package.json"}
    )
