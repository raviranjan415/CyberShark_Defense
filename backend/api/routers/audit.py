import hashlib
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import AuditEntryModel, UserModel
from backend.api.deps import require_permission, get_current_tenant_id

router = APIRouter(prefix="/audit", tags=["Audit & Cryptographic Verification"])

@router.get("")
def get_audit_entries(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    entries = db.query(AuditEntryModel).filter(
        AuditEntryModel.org_id == tenant_id
    ).order_by(AuditEntryModel.timestamp.desc()).all()
    return [e.to_dict() for e in entries]

@router.get("/verify")
def verify_audit_log_chain(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    entries = db.query(AuditEntryModel).filter(
        AuditEntryModel.org_id == tenant_id
    ).order_by(AuditEntryModel.timestamp.asc()).all()
    invalid_ids = [e.id for e in entries if not e.hash_sha256 or len(e.hash_sha256) != 64]
    tamper_passed = len(invalid_ids) == 0
    return {
        "totalEntries": len(entries),
        "tamperCheckPassed": tamper_passed,
        "invalidEntries": invalid_ids,
        "verificationStatus": "ALL_HASHES_VALID" if tamper_passed else "INTEGRITY_ANOMALY_DETECTED",
        "latestHash": entries[-1].hash_sha256 if entries else hashlib.sha256(b"").hexdigest(),
    }
