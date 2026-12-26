import datetime
import json
import uuid
import hashlib
from typing import Dict, List, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import InvestigationModel, IncidentModel, AlertModel, EvidenceModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, verify_tenant_access
from backend.engine import ai_inventory_report_service as inv_report_svc
from backend.engine.audit_logger import log_audit_event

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
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "stage": "Investigation Opened",
            "event": f"Workspace initialized by {current_user.name}",
        }]),
        notes_json=json.dumps([]),
    )
    db.add(new_inv)
    db.commit()
    db.refresh(new_inv)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INVESTIGATION_CREATED",
        entity_type="INVESTIGATION",
        entity_id=inv_id,
        org_id=tenant_id,
        metadata={"title": req.title, "priority": req.priority},
    )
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
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    inv = db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation workspace not found")
    verify_tenant_access(inv.org_id, tenant_id)

    before = {"status": inv.status, "priority": inv.priority, "assignedAnalyst": inv.assigned_analyst}
    if req.status:
        inv.status = req.status
    if req.priority:
        inv.priority = req.priority
    if req.assignedAnalyst:
        inv.assigned_analyst = req.assignedAnalyst

    db.commit()
    db.refresh(inv)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INVESTIGATION_UPDATED",
        entity_type="INVESTIGATION",
        entity_id=inv_id,
        org_id=tenant_id,
        metadata={
            "before": before,
            "after": {"status": inv.status, "priority": inv.priority, "assignedAnalyst": inv.assigned_analyst},
        },
    )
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
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "note": req.note,
    })
    inv.notes_json = json.dumps(notes)
    db.commit()
    return {"success": True, "notes": notes}

@router.post("/{inv_id}/export-package")
def export_investigation_package(
    inv_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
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
        "exportedAt": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "tenant": tenant_id,
        "investigation": inv_dict,
        "evidenceChain": evidence_manifest,
        "cryptographicIntegritySeal": hashlib.sha256(
            f"{inv.id}|{tenant_id}|{len(evidence_manifest)}".encode("utf-8")
        ).hexdigest(),
    }

    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INVESTIGATION_PACKAGE_EXPORTED",
        entity_type="INVESTIGATION",
        entity_id=inv_id,
        org_id=tenant_id,
        metadata={"evidenceCount": len(evidence_manifest), "integritySeal": package["cryptographicIntegritySeal"]},
    )

    return Response(
        content=json.dumps(package, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=investigation_{inv_id}_package.json"}
    )


class RequestInventoryReportBody(BaseModel):
    required_level: Optional[str] = Field(default=None)
    requiredLevel: Optional[str] = Field(default=None)
    history_window_days: Optional[int] = Field(default=None)
    historyWindowDays: Optional[int] = Field(default=None)
    incident_id: Optional[str] = Field(default=None)
    incidentId: Optional[str] = Field(default=None)
    title: Optional[str] = Field(default=None)
    allowance_note: Optional[str] = Field(default="")
    allowanceNote: Optional[str] = Field(default=None)
    allow_now: Optional[bool] = Field(default=None)
    allowNow: Optional[bool] = Field(default=None)


class AllowInventoryReportBody(BaseModel):
    allowance_note: Optional[str] = Field(default="")
    allowanceNote: Optional[str] = Field(default=None)


class RejectInventoryReportBody(BaseModel):
    reason: Optional[str] = Field(default="")
    allowance_note: Optional[str] = Field(default=None)
    allowanceNote: Optional[str] = Field(default=None)


@router.get("/{investigation_id}/inventory-reports")
def list_investigation_inventory_reports(
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return inv_report_svc.list_inventory_reports(
        db=db,
        tenant_id=tenant_id,
        investigation_id=investigation_id,
    )


@router.post("/{investigation_id}/inventory-reports/request")
async def request_investigation_inventory_report(
    investigation_id: str,
    req: RequestInventoryReportBody = RequestInventoryReportBody(),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    req_level = req.required_level or req.requiredLevel or "L2_ANALYST"
    win_days = req.history_window_days if req.history_window_days is not None else (req.historyWindowDays or 30)
    inc_id = req.incident_id or req.incidentId
    note = req.allowanceNote if req.allowanceNote is not None else (req.allowance_note or "")
    allow_now = bool(req.allow_now if req.allow_now is not None else (req.allowNow or False))

    return await inv_report_svc.request_inventory_report(
        db=db,
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        current_user=current_user,
        required_level=req_level,
        incident_id=inc_id,
        title=req.title,
        history_window_days=win_days,
        allowance_note=note,
        allow_now=allow_now,
    )


@router.post("/{investigation_id}/inventory-reports/{report_id}/allow")
async def allow_investigation_inventory_report(
    investigation_id: str,
    report_id: str,
    req: Optional[AllowInventoryReportBody] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    note = ""
    if req is not None:
        note = req.allowanceNote if req.allowanceNote is not None else (req.allowance_note or "")
    return await inv_report_svc.allow_and_generate_report(
        db=db,
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        report_id=report_id,
        current_user=current_user,
        allowance_note=note,
    )


@router.post("/{investigation_id}/inventory-reports/{report_id}/reject")
def reject_investigation_inventory_report(
    investigation_id: str,
    report_id: str,
    req: Optional[RejectInventoryReportBody] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    reason = ""
    if req is not None:
        reason = req.reason or req.allowanceNote or req.allowance_note or ""
    return inv_report_svc.reject_inventory_report(
        db=db,
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        report_id=report_id,
        current_user=current_user,
        reason=reason,
    )


@router.get("/{investigation_id}/inventory-reports/{report_id}")
def get_investigation_inventory_report(
    investigation_id: str,
    report_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return inv_report_svc.get_inventory_report(
        db=db,
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        report_id=report_id,
    )


@router.get("/{investigation_id}/inventory-reports/{report_id}/export")
def export_investigation_inventory_report(
    investigation_id: str,
    report_id: str,
    format: str = Query("json"),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    content, media_type, filename, sha256_hex = inv_report_svc.render_report_export(
        db=db,
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        report_id=report_id,
        file_format=format,
        current_user=current_user,
    )
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INVESTIGATION_INVENTORY_REPORT_EXPORTED",
        entity_type="INVESTIGATION",
        entity_id=investigation_id,
        org_id=tenant_id,
        metadata={"reportId": report_id, "format": format, "sha256": sha256_hex},
    )

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "X-CyberShark-Report-SHA256": sha256_hex,
        },
    )
