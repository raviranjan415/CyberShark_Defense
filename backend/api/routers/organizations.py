import datetime
import json
import uuid
from typing import Dict, List, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import OrganizationModel, UserModel
from backend.api.deps import (
    ALL_PERMISSIONS,
    ADMIN_ONLY,
    canonical_role,
    get_current_tenant_id,
    get_current_user,
    require_permission,
    require_role,
)
from backend.engine.audit_logger import log_audit_event

router = APIRouter(prefix="/organizations", tags=["Multi-Tenant Organizations"])


class OrganizationCreateRequest(BaseModel):
    name: str
    slug: str
    domain: str
    plan: Optional[str] = "ENTERPRISE"
    jurisdiction: Optional[str] = "GLOBAL"
    settings: Optional[Dict[str, Any]] = {}


class OrganizationCompliancePolicyRequest(BaseModel):
    jurisdiction: Optional[str] = None
    applicableRegulations: Optional[List[str]] = None
    restrictedPermissions: Optional[List[str]] = None
    retentionDays: Optional[int] = None


@router.get("")
def list_organizations(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    if current_user.role == "SUPER_ADMIN":
        orgs = db.query(OrganizationModel).all()
    else:
        orgs = db.query(OrganizationModel).filter(OrganizationModel.id == current_user.org_id).all()
    return [o.to_dict() for o in orgs]


@router.post("")
def create_organization(
    req: OrganizationCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_role(["SUPER_ADMIN"])),
):
    existing = db.query(OrganizationModel).filter(
        (OrganizationModel.slug == req.slug) | (OrganizationModel.domain == req.domain)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Organization with this slug or domain already exists",
        )

    org_id = f"ORG-{uuid.uuid4().hex[:8].upper()}"
    settings_payload = dict(req.settings or {"retentionDays": 365, "mfaRequired": True})
    if req.jurisdiction:
        settings_payload["jurisdiction"] = req.jurisdiction.strip().upper()
    new_org = OrganizationModel(
        id=org_id,
        name=req.name,
        slug=req.slug.lower(),
        domain=req.domain.lower(),
        plan=req.plan or "ENTERPRISE",
        status="ACTIVE",
        settings_json=json.dumps(settings_payload),
    )
    db.add(new_org)
    db.commit()
    db.refresh(new_org)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="ORGANIZATION_CREATED",
        entity_type="ORGANIZATION",
        entity_id=org_id,
        status="SUCCESS",
        org_id=org_id,
        metadata={"slug": new_org.slug, "domain": new_org.domain, "plan": new_org.plan},
    )
    return new_org.to_dict()


@router.get("/current")
def get_current_organization(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    org = db.query(OrganizationModel).filter(OrganizationModel.id == tenant_id).first()
    if not org:
        org = db.query(OrganizationModel).filter(OrganizationModel.id == "ORG-CYBERSHARK").first()
    return org.to_dict() if org else {
        "id": tenant_id,
        "name": "CyberShark Defense Enterprise",
        "slug": "cybershark",
        "plan": "ENTERPRISE",
        "status": "ACTIVE",
    }


@router.patch("/current/policy")
def update_organization_policy(
    req: OrganizationCompliancePolicyRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_USERS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Update organization jurisdiction, applicable compliance frameworks, or locked permissions."""
    org = db.query(OrganizationModel).filter(OrganizationModel.id == tenant_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    cfg = json.loads(org.settings_json or "{}") if org.settings_json else {}
    before = dict(cfg)
    if req.jurisdiction is not None:
        cfg["jurisdiction"] = req.jurisdiction.strip().upper()
    if req.applicableRegulations is not None:
        cfg["applicableRegulations"] = [str(r).strip().upper() for r in req.applicableRegulations if str(r).strip()]
    if req.restrictedPermissions is not None:
        if canonical_role(current_user.role) not in ("SUPER_ADMIN", "ORG_ADMIN"):
            raise HTTPException(status_code=403, detail="Only administrators may modify restricted policy locks")
        cleaned = [
            str(p).strip().upper()
            for p in req.restrictedPermissions
            if str(p).strip().upper() in ALL_PERMISSIONS and str(p).strip().upper() not in ADMIN_ONLY
        ]
        cfg["restrictedPermissions"] = sorted(set(cleaned))
    if req.retentionDays is not None:
        cfg["retentionDays"] = max(1, min(3650, int(req.retentionDays)))
    org.settings_json = json.dumps(cfg)
    db.commit()
    db.refresh(org)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="ORGANIZATION_POLICY_UPDATED",
        entity_type="ORGANIZATION",
        entity_id=tenant_id,
        status="SUCCESS",
        org_id=tenant_id,
        metadata={"before": before, "after": cfg, "reason": "Organization jurisdiction/access policy updated"},
    )
    return org.to_dict()
