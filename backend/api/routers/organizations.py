import datetime
import json
import uuid
from typing import Dict, List, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import OrganizationModel, UserModel
from backend.api.deps import get_current_user, require_role

router = APIRouter(prefix="/organizations", tags=["Multi-Tenant Organizations"])

class OrganizationCreateRequest(BaseModel):
    name: str
    slug: str
    domain: str
    plan: Optional[str] = "ENTERPRISE"
    settings: Optional[Dict[str, Any]] = {}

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

@router.post("", dependencies=[Depends(require_role(["SUPER_ADMIN"]))])
def create_organization(
    req: OrganizationCreateRequest,
    db: Session = Depends(get_db),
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
    new_org = OrganizationModel(
        id=org_id,
        name=req.name,
        slug=req.slug.lower(),
        domain=req.domain.lower(),
        plan=req.plan or "ENTERPRISE",
        status="ACTIVE",
        settings_json=json.dumps(req.settings or {"retentionDays": 365, "mfaRequired": True}),
    )
    db.add(new_org)
    db.commit()
    db.refresh(new_org)
    return new_org.to_dict()

@router.get("/current")
def get_current_organization(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    org = db.query(OrganizationModel).filter(OrganizationModel.id == current_user.org_id).first()
    if not org:
        # Fallback
        org = db.query(OrganizationModel).filter(OrganizationModel.id == "ORG-CYBERSHARK").first()
    return org.to_dict() if org else {
        "id": "ORG-CYBERSHARK",
        "name": "CyberShark Defense Enterprise",
        "slug": "cybershark",
        "plan": "ENTERPRISE",
        "status": "ACTIVE"
    }
