import pytest
from backend.engine.soar_engine import soar_engine
from backend.database.session import SessionLocal
from backend.database.models import SOARActionModel, AssetModel, AuditEntryModel

def test_playbook_listing():
    playbooks = soar_engine.get_playbooks()
    assert len(playbooks) >= 3
    assert any(p["id"] == "PB-001" for p in playbooks)
    assert any(p["id"] == "PB-002" for p in playbooks)

def test_soar_approval_and_verification():
    db = SessionLocal()
    # Check baseline SOAR action
    action = db.query(SOARActionModel).first()
    assert action is not None
    action_id = action.id
    db.close()

    result = soar_engine.approve_action(action_id, approver_name="Marcus Chen")
    assert result is not None
    assert result["approvalStatus"] == "EXECUTED"
    assert result["approvedBy"] == "Marcus Chen"
    assert result["auditHash"] is not None

    # Check asset status was updated to ISOLATED
    db = SessionLocal()
    asset = db.query(AssetModel).filter(AssetModel.hostname == "DESKTOP-001").first()
    assert asset is not None
    assert asset.status == "ISOLATED"

    # Check audit entry created
    audit = db.query(AuditEntryModel).filter(
        AuditEntryModel.action == f"SOAR_{result['actionType']}",
        AuditEntryModel.hash_sha256 == result["auditHash"],
    ).one()
    assert audit is not None
    assert audit.status == "VERIFIED"
    db.close()
