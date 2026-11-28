from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import VulnerabilityModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, verify_tenant_access

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])

class UpdateVulnerabilityStatusRequest(BaseModel):
    status: str  # UNPATCHED, IN_REMEDIATION, PATCHED, RISK_ACCEPTED

@router.get("")
def get_vulnerabilities(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    items = db.query(VulnerabilityModel).filter(VulnerabilityModel.org_id == tenant_id).all()
    return [v.to_dict() for v in items]

@router.get("/{vuln_id}")
def get_vulnerability_by_id(
    vuln_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    v = db.query(VulnerabilityModel).filter(VulnerabilityModel.id == vuln_id).first()
    if not v:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    verify_tenant_access(v.org_id, tenant_id)
    return v.to_dict()

@router.patch("/{vuln_id}/status")
def update_vulnerability_status(
    vuln_id: str,
    req: UpdateVulnerabilityStatusRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    v = db.query(VulnerabilityModel).filter(VulnerabilityModel.id == vuln_id).first()
    if not v:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    verify_tenant_access(v.org_id, tenant_id)
    v.status = req.status.upper()
    db.commit()
    db.refresh(v)
    return v.to_dict()
