from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import VulnerabilityModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, verify_tenant_access
from backend.infrastructure.opensearch import opensearch_service
from backend.inventory.base import sanitize_engine_brand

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


@router.get("/live")
@router.get("/live/query")
def query_live_vulnerabilities(
    agentId: Optional[str] = None,
    severity: Optional[str] = None,
    cveId: Optional[str] = None,
    page: int = 1,
    size: int = 100,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Query live CVE vulnerability state index (`wazuh-states-vulnerabilities-*`) from CyberShark Indexer."""
    try:
        raw = opensearch_service.search_wazuh_vulnerabilities(
            agent_id=agentId,
            severity=severity,
            cve_id=cveId,
            page=page,
            size=size,
        )
        normalized = []
        for doc in raw.get("vulnerabilities", []):
            vuln = doc.get("vulnerability") if isinstance(doc.get("vulnerability"), dict) else {}
            pkg = doc.get("package") if isinstance(doc.get("package"), dict) else {}
            agent = doc.get("agent") if isinstance(doc.get("agent"), dict) else {}
            score = (vuln.get("score") or {}).get("base") if isinstance(vuln.get("score"), dict) else vuln.get("cvss")
            normalized.append({
                "id": f"{agent.get('id', 'UNK')}-{vuln.get('id', 'CVE')}",
                "cveId": vuln.get("id"),
                "title": vuln.get("title") or vuln.get("description") or vuln.get("id"),
                "description": sanitize_engine_brand(vuln.get("description") or ""),
                "severity": str(vuln.get("severity") or "medium").lower(),
                "cvssScore": score,
                "packageName": pkg.get("name"),
                "packageVersion": pkg.get("version"),
                "fixVersion": pkg.get("fixed_version") or vuln.get("fix"),
                "affectedAgentId": agent.get("id"),
                "affectedAssetName": agent.get("name"),
                "detectedAt": vuln.get("detected_at"),
                "referenceUrl": vuln.get("reference"),
                "status": "UNPATCHED",
                "orgId": tenant_id,
            })
        return {
            "indexer_connected": True,
            "indexer_error": None,
            "total": raw.get("total", len(normalized)),
            "vulnerabilities": normalized,
        }
    except Exception as exc:
        return {
            "indexer_connected": False,
            "indexer_error": sanitize_engine_brand(exc),
            "total": 0,
            "vulnerabilities": [],
        }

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
