from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, require_permission
from backend.database.models import AuditEntryModel, UserModel
from backend.database.session import get_db
from backend.engine.audit_logger import verify_audit_chain

router = APIRouter(prefix="/audit", tags=["Audit & Cryptographic Verification"])


@router.get("")
def get_audit_entries(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    entries = (
        db.query(AuditEntryModel)
        .filter(AuditEntryModel.org_id == tenant_id)
        .order_by(AuditEntryModel.chain_seq.desc(), AuditEntryModel.timestamp.desc())
        .all()
    )
    return [e.to_dict() for e in entries]


@router.get("/verify")
def verify_audit_log_chain(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_AUDIT")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Verify cryptographic SHA-256 hash chain across all tenant audit entries."""
    return verify_audit_chain(db, tenant_id)
