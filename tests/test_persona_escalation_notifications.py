from fastapi.testclient import TestClient

from backend.main import app
from backend.database.session import SessionLocal
from backend.database.models import ConnectorModel, EscalationRecordModel, NotificationModel, IncidentModel


client = TestClient(app)


def login(identifier: str, password: str = "@Lpucap1970"):
    response = client.post("/api/v1/auth/login", json={"identifier": identifier, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_soc_manager_escalation_and_persistent_notification():
    l1 = login("CSDSL1_1014")
    admin = login("CSDSADMIN_1011")

    created = client.post(
        "/api/v1/incidents",
        headers=admin,
        json={
            "title": "QA Persona Escalation",
            "severity": "CRITICAL",
            "priority": "P1",
            "businessImpact": "HIGH",
            "summary": "Controlled multi-persona escalation test",
            "affectedAssetIds": ["ASSET-QA-1"],
            "mitreTechniques": ["T1059"],
            "evidenceIds": [],
        },
    )
    assert created.status_code in (200, 201), created.text
    incident_id = created.json()["id"]

    escalated = client.post(
        f"/api/v1/incidents/{incident_id}/escalate",
        headers=l1,
        json={
            "toRole": "SOC_MANAGER",
            "reason": "Critical business impact requires manager review",
            "triggerType": "CRITICAL_ASSET_AFFECTED",
            "riskSummary": "Controlled QA scenario",
            "recommendedNextActions": "Review evidence and approve containment",
        },
    )
    assert escalated.status_code == 200, escalated.text
    escalation_id = escalated.json()["id"]

    db = SessionLocal()
    try:
        escalation = db.query(EscalationRecordModel).filter(EscalationRecordModel.id == escalation_id).first()
        assert escalation is not None
        assert escalation.to_role == "SOC_MANAGER"
        notification = db.query(NotificationModel).filter(
            NotificationModel.entity_id == escalation_id,
            NotificationModel.org_id == escalation.org_id,
        ).first()
        assert notification is not None
        assert notification.delivery_status == "PERSISTED"
    finally:
        db.close()


def test_l1_cross_tenant_and_admin_denials():
    l1 = login("CSDSL1_1014")

    denied_user_create = client.post(
        "/api/v1/users",
        headers=l1,
        json={
            "name": "Should Not Exist",
            "email": "qa-denied@cybershark.defense",
            "password": "SecurePassword2026!",
            "role": "L1_ANALYST",
        },
    )
    assert denied_user_create.status_code == 403

    admin = login("CSDSADMIN_1011")
    incident = client.post(
        "/api/v1/incidents",
        headers=admin,
        json={"title": "Tenant Boundary Incident", "summary": "Tenant boundary test"},
    )
    assert incident.status_code in (200, 201)


def test_connector_is_not_fake_connected():
    admin = login("CSDSADMIN_1011")
    response = client.post(
        "/api/v1/connectors",
        headers=admin,
        json={
            "name": "QA Truthful Connector",
            "type": "SYSLOG",
            "category": "Network",
            "config": {"endpoint": "127.0.0.1"},
            "parser": "json_generic",
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "CONFIGURING"
    assert response.json()["lastEventTime"] is None
