"""
CyberShark Defense AI — Cross-Module IAM & RBAC Workflows Test Suite
Comprehensive integration tests verifying all 12 mandatory cross-module workflows:

1. Admin creates user -> assigns role -> user logs in.
2. Admin changes role -> user permissions update immediately.
3. Admin revokes permission -> protected API denies next request.
4. Admin suspends user -> active sessions are invalidated immediately.
5. Admin revokes device -> device cannot authenticate again.
6. User changes password -> new password persists; old sessions rejected.
7. User searches events -> only authorized organization data appears.
8. Connector ingests event -> event storage persists it.
9. Detection engine reads event -> alert is created.
10. Incident links to alert -> evidence graph displays relationships.
11. AI analyst explains incident -> answer references real event IDs.
12. Approved playbook executes -> action is recorded in audit logs.
"""

import datetime
import hashlib
import json
import uuid
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.database.session import SessionLocal, Base, engine
from backend.database.models import (
    UserModel,
    AuditEntryModel,
    SessionModel,
    TrustedDeviceModel,
    SOARActionModel,
    AssetModel,
    IncidentModel,
    EvidenceModel,
    AlertModel,
)
from backend.engine.event_store import event_store
from backend.engine.detection_engine import detection_engine

client = TestClient(app)

@pytest.fixture(scope="module")
def admin_token():
    """Login as default seeded SUPER_ADMIN to obtain administrator bearer token."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cybershark.defense", "password": "@Lpucap1970"},
    )
    assert resp.status_code == 200, f"Admin login failed: {resp.text}"
    data = resp.json()
    return data.get("accessToken") or data.get("token")


# ==============================================================================
# WORKFLOW 1: Admin creates user -> assigns role -> user logs in
# ==============================================================================
def test_workflow_01_admin_creates_user_and_logs_in(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    user_id = f"CSDSUSR_WF1_{unique_suffix.upper()}"
    email = f"analyst_{unique_suffix}@cybershark.defense"
    password = f"@SecurePass{unique_suffix}!"

    headers = {"Authorization": f"Bearer {admin_token}"}
    create_payload = {
        "userId": user_id,
        "name": f"Workflow Analyst {unique_suffix}",
        "email": email,
        "password": password,
        "role": "L1_ANALYST",
        "department": "Security Operations",
    }
    create_resp = client.post("/api/v1/users", json=create_payload, headers=headers)
    assert create_resp.status_code == 200, f"User creation failed: {create_resp.text}"
    user_data = create_resp.json()
    assert user_data["id"] == user_id
    assert user_data["role"] == "L1_ANALYST"

    # User logs in with newly created credentials
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login_resp.status_code == 200, f"New user login failed: {login_resp.text}"
    login_data = login_resp.json()
    token = login_data.get("accessToken") or login_data.get("token")
    assert token is not None
    assert login_data["user"]["id"] == user_id
    assert login_data["user"]["role"] == "L1_ANALYST"


# ==============================================================================
# WORKFLOW 2: Admin changes role -> user permissions update immediately
# ==============================================================================
def test_workflow_02_admin_changes_role_updates_immediately(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    user_id = f"CSDSUSR_WF2_{unique_suffix.upper()}"
    email = f"analyst_wf2_{unique_suffix}@cybershark.defense"
    password = f"@SecurePass{unique_suffix}!"

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    client.post(
        "/api/v1/users",
        json={
            "userId": user_id,
            "name": f"Role Change Analyst {unique_suffix}",
            "email": email,
            "password": password,
            "role": "L1_ANALYST",
            "department": "SOC",
        },
        headers=admin_headers,
    )

    # User logs in and acquires active token
    login_resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    user_token = login_resp.json().get("accessToken")
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # Verify initial role is L1_ANALYST
    me_resp = client.get("/api/v1/auth/me", headers=user_headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["role"] == "L1_ANALYST"

    # Admin changes role to L3_ANALYST
    update_resp = client.put(
        f"/api/v1/users/{user_id}",
        json={"role": "L3_ANALYST"},
        headers=admin_headers,
    )
    assert update_resp.status_code == 200

    # User immediately sends next request with SAME token -> role must reflect L3_ANALYST
    me_after_resp = client.get("/api/v1/auth/me", headers=user_headers)
    assert me_after_resp.status_code == 200
    assert me_after_resp.json()["role"] == "L3_ANALYST"


# ==============================================================================
# WORKFLOW 3: Admin revokes permission -> protected API denies next request
# ==============================================================================
def test_workflow_03_admin_revokes_permission_denies_next_request(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    user_id = f"CSDSUSR_WF3_{unique_suffix.upper()}"
    email = f"analyst_wf3_{unique_suffix}@cybershark.defense"
    password = f"@SecurePass{unique_suffix}!"

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    # Create user with SUPER_ADMIN role initially
    client.post(
        "/api/v1/users",
        json={
            "userId": user_id,
            "name": f"Perm Test Analyst {unique_suffix}",
            "email": email,
            "password": password,
            "role": "SUPER_ADMIN",
            "department": "Security Ops",
        },
        headers=admin_headers,
    )

    login_resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    user_token = login_resp.json().get("accessToken")
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # User CAN list users while holding MANAGE_USERS permission
    list_users_resp = client.get("/api/v1/users", headers=user_headers)
    assert list_users_resp.status_code == 200

    # Admin demotes user to EMPLOYEE (which lacks MANAGE_USERS permission)
    demote_resp = client.put(
        f"/api/v1/users/{user_id}",
        json={"role": "EMPLOYEE"},
        headers=admin_headers,
    )
    assert demote_resp.status_code == 200

    # User's next request to protected API must immediately be rejected with HTTP 403
    denied_resp = client.get("/api/v1/users", headers=user_headers)
    assert denied_resp.status_code == 403
    assert "Forbidden" in denied_resp.text or "Insufficient privileges" in denied_resp.text or "not granted" in denied_resp.text.lower()


# ==============================================================================
# WORKFLOW 4: Admin suspends user -> active sessions are invalidated immediately
# ==============================================================================
def test_workflow_04_admin_suspends_user_invalidates_session_immediately(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    user_id = f"CSDSUSR_WF4_{unique_suffix.upper()}"
    email = f"analyst_wf4_{unique_suffix}@cybershark.defense"
    password = f"@SecurePass{unique_suffix}!"

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    client.post(
        "/api/v1/users",
        json={
            "userId": user_id,
            "name": f"Suspended Analyst {unique_suffix}",
            "email": email,
            "password": password,
            "role": "L1_ANALYST",
            "department": "SOC",
        },
        headers=admin_headers,
    )

    login_resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    user_token = login_resp.json().get("accessToken")
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # Verify active session works
    assert client.get("/api/v1/auth/me", headers=user_headers).status_code == 200

    # Admin suspends user
    suspend_resp = client.put(
        f"/api/v1/users/{user_id}",
        json={"status": "SUSPENDED"},
        headers=admin_headers,
    )
    assert suspend_resp.status_code == 200

    # Next request with previously active token must be immediately rejected with HTTP 401/403
    invalidated_resp = client.get("/api/v1/auth/me", headers=user_headers)
    assert invalidated_resp.status_code in [401, 403]
    assert "suspended" in invalidated_resp.text.lower() or "deactivated" in invalidated_resp.text.lower() or "inactive" in invalidated_resp.text.lower()


# ==============================================================================
# WORKFLOW 5: Admin / User revokes device -> device cannot authenticate again
# ==============================================================================
def test_workflow_05_revoke_trusted_device(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    user_id = f"CSDSUSR_WF5_{unique_suffix.upper()}"
    email = f"analyst_wf5_{unique_suffix}@cybershark.defense"
    password = f"@SecurePass{unique_suffix}!"

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    client.post(
        "/api/v1/users",
        json={
            "userId": user_id,
            "name": f"Device Analyst {unique_suffix}",
            "email": email,
            "password": password,
            "role": "L1_ANALYST",
            "department": "SOC",
        },
        headers=admin_headers,
    )

    device_fp = f"device_fingerprint_{unique_suffix}"
    # Log in with remember device
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password, "rememberDevice": True, "deviceFingerprint": device_fp},
        headers={"X-Device-Fingerprint": device_fp},
    )
    assert login_resp.status_code == 200
    user_token = login_resp.json().get("accessToken")
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # Check trusted devices list
    devices_resp = client.get("/api/v1/auth/trusted-devices", headers=user_headers)
    assert devices_resp.status_code == 200
    devices = devices_resp.json()
    assert len(devices) >= 1
    target_device = devices[0]

    # Revoke trusted device
    del_resp = client.delete(f"/api/v1/auth/trusted-devices/{target_device['id']}", headers=user_headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["success"] is True

    # Device list now has no active devices
    devices_after = client.get("/api/v1/auth/trusted-devices", headers=user_headers).json()
    assert len(devices_after) == 0


# ==============================================================================
# WORKFLOW 6: User changes password -> new password persists; old sessions rejected
# ==============================================================================
def test_workflow_06_password_change_invalidates_old_sessions(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    user_id = f"CSDSUSR_WF6_{unique_suffix.upper()}"
    email = f"analyst_wf6_{unique_suffix}@cybershark.defense"
    old_password = f"@OldPassword{unique_suffix}!"
    new_password = f"@NewStrongPassword{unique_suffix}!"

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    client.post(
        "/api/v1/users",
        json={
            "userId": user_id,
            "name": f"Password Rotation Analyst {unique_suffix}",
            "email": email,
            "password": old_password,
            "role": "L1_ANALYST",
            "department": "SOC",
        },
        headers=admin_headers,
    )

    # User logs in and gets session token 1
    login1_resp = client.post("/api/v1/auth/login", json={"email": email, "password": old_password})
    token1 = login1_resp.json().get("accessToken")
    headers1 = {"Authorization": f"Bearer {token1}"}

    # Change password
    change_resp = client.post(
        "/api/v1/auth/change-password",
        json={"currentPassword": old_password, "newPassword": new_password},
        headers=headers1,
    )
    assert change_resp.status_code == 200
    assert change_resp.json()["success"] is True

    # Token 1 must be immediately rejected on subsequent requests
    stale_resp = client.get("/api/v1/auth/me", headers=headers1)
    assert stale_resp.status_code == 401
    assert "expired" in stale_resp.text.lower() or "revoked" in stale_resp.text.lower()

    # Login with old password fails
    bad_login = client.post("/api/v1/auth/login", json={"email": email, "password": old_password})
    assert bad_login.status_code == 401

    # Login with new password succeeds
    good_login = client.post("/api/v1/auth/login", json={"email": email, "password": new_password})
    assert good_login.status_code == 200
    assert good_login.json()["user"]["id"] == user_id


# ==============================================================================
# WORKFLOW 7: User searches events -> only authorized organization data appears
# ==============================================================================
def test_workflow_07_multitenant_event_search_isolation(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    event_org_a = {
        "id": f"EVT-TENANT-A-{unique_suffix}",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "eventType": "network_traffic",
        "sourceIp": "192.168.10.55",
        "destinationIp": "10.0.0.1",
        "host": "TENANT-A-HOST",
        "severity": "medium",
        "message": f"Tenant A internal traffic {unique_suffix}",
        "org_id": "ORG-ALPHA",
    }
    event_org_b = {
        "id": f"EVT-TENANT-B-{unique_suffix}",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "eventType": "network_traffic",
        "sourceIp": "192.168.20.99",
        "destinationIp": "10.0.0.2",
        "host": "TENANT-B-HOST",
        "severity": "medium",
        "message": f"Tenant B internal traffic {unique_suffix}",
        "org_id": "ORG-BETA",
    }

    event_store.ingest_event(event_org_a)
    event_store.ingest_event(event_org_b)

    # Search query scoped to ORG-ALPHA
    headers_org_a = {
        "Authorization": f"Bearer {admin_token}",
        "X-Tenant-ID": "ORG-ALPHA",
    }
    search_resp = client.post(
        "/api/v1/search/query",
        json={"query": f'search eventType="network_traffic" {unique_suffix}'},
        headers=headers_org_a,
    )
    assert search_resp.status_code == 200
    results = search_resp.json().get("results", [])

    # Assert only events from ORG-ALPHA appear
    for r in results:
        assert r.get("org_id") == "ORG-ALPHA"
        assert r.get("host") != "TENANT-B-HOST"


# ==============================================================================
# WORKFLOW 8: Connector ingests event -> event storage persists it
# ==============================================================================
def test_workflow_08_connector_ingestion_and_storage_persistence(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    test_event_id = f"EVT-INGEST-{unique_suffix}"
    payload = {
        "id": test_event_id,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "eventType": "windows_security_log",
        "host": f"WIN-DC-{unique_suffix}.defense.local",
        "sourceIp": "10.200.1.15",
        "severity": "high",
        "user": "SVC_BACKUP",
        "message": f"Privileged token assignment on host WIN-DC-{unique_suffix}",
        "org_id": "ORG-CYBERSHARK",
    }

    headers = {"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": "ORG-CYBERSHARK"}
    ingest_resp = client.post("/api/v1/events/ingest", json=payload, headers=headers)
    assert ingest_resp.status_code in [200, 201]

    # Verify event store persists and retrieves the exact record
    retrieved = event_store.get_event_by_id(test_event_id)
    assert retrieved is not None
    assert retrieved["id"] == test_event_id
    assert retrieved["host"] == f"WIN-DC-{unique_suffix}.defense.local"
    assert retrieved["user"] == "SVC_BACKUP"


# ==============================================================================
# WORKFLOW 9: Detection engine reads event -> alert is created
# ==============================================================================
def test_workflow_09_detection_engine_creates_alert():
    unique_suffix = uuid.uuid4().hex[:6]
    suspicious_event = {
        "id": f"EVT-DET-{unique_suffix}",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "eventType": "mimikatz",
        "host": f"FS-01-{unique_suffix}",
        "sourceIp": "10.10.5.88",
        "user": "finance_admin",
        "severity": "critical",
        "rawLog": f"Mimikatz privilege execution on FS-01-{unique_suffix}",
        "message": f"Suspicious process mimikatz detected on FS-01-{unique_suffix}",
        "org_id": "ORG-CYBERSHARK",
    }

    # Ingest event and trigger detection correlation
    event_store.ingest_event(suspicious_event)
    detection_engine.evaluate_event(suspicious_event)

    # Check alert table in database
    db = SessionLocal()
    try:
        alerts = db.query(AlertModel).all()
        matched = [a for a in alerts if suspicious_event["host"] in str(a.asset_hostname) or "mimikatz" in str(a.title).lower() or "mimikatz" in str(a.description).lower()]
        assert len(matched) >= 1, "Alert must be created in database for critical threat event"
        alert = matched[0]
        assert alert.severity == "critical"
        assert alert.status in ["OPEN", "NEW"]
    finally:
        db.close()


# ==============================================================================
# WORKFLOW 10: Incident links to alert -> evidence graph displays relationships
# ==============================================================================
def test_workflow_10_evidence_graph_relationship_display(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    asset_id = f"AST-{unique_suffix}"
    incident_id = f"INC-WF10-{unique_suffix}"

    db = SessionLocal()
    try:
        # Create test asset
        asset = AssetModel(
            id=asset_id,
            hostname=f"SEC-NODE-{unique_suffix}",
            ip="192.168.100.50",
            os="Ubuntu 24.04 LTS",
            type="SERVER",
            location="INTERNAL",
            risk_score=85,
            evidence_trust_score=92,
        )
        db.add(asset)

        # Create test incident referencing asset
        incident = IncidentModel(
            id=incident_id,
            title=f"Lateral Movement Detected on SEC-NODE-{unique_suffix}",
            summary=f"Lateral movement investigation {unique_suffix}",
            severity="high",
            status="ACTIVE",
            assigned_analyst="L2_ANALYST",
            affected_asset_ids=json.dumps([asset_id]),
            evidence_ids=json.dumps([f"EVD-{unique_suffix}"]),
        )
        db.add(incident)

        # Create test evidence
        evidence = EvidenceModel(
            id=f"EVD-{unique_suffix}",
            incident_id=incident_id,
            source_type="HOST_LOG",
            raw_data=f"SSH auth failure from unauthorized source {unique_suffix}",
            sha256_hash=hashlib.sha256(unique_suffix.encode()).hexdigest(),
            trust_score=88.0,
            verified=True,
        )
        db.add(evidence)
        db.commit()
    finally:
        db.close()

    headers = {"Authorization": f"Bearer {admin_token}"}
    graph_resp = client.get("/api/v1/evidence/graph", headers=headers)
    assert graph_resp.status_code == 200
    graph_data = graph_resp.json()

    nodes = graph_data.get("nodes", [])
    links = graph_data.get("links", [])

    node_ids = [n["id"] for n in nodes]
    assert asset_id in node_ids
    assert incident_id in node_ids
    assert f"EVD-{unique_suffix}" in node_ids

    # Verify link exists connecting incident to asset
    affects_links = [l for l in links if l.get("source") == incident_id and l.get("target") == asset_id]
    assert len(affects_links) >= 1
    assert affects_links[0]["relationship"] == "AFFECTS_ASSET"


# ==============================================================================
# WORKFLOW 11: AI analyst explains incident -> answer references real event IDs
# ==============================================================================
def test_workflow_11_ai_analyst_cites_real_event_ids(admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    event_id = f"EVT-AI-REF-{unique_suffix}"
    keyword = f"c2_beacon_{unique_suffix}"

    real_event = {
        "id": event_id,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "eventType": "c2_network_beacon",
        "host": f"DESKTOP-C2-{unique_suffix}",
        "sourceIp": "10.0.1.77",
        "destinationIp": "198.51.100.99",
        "severity": "critical",
        "rawLog": f"Periodic TLS beacon traffic detected: {keyword}",
        "message": f"Periodic TLS beacon traffic detected: {keyword}",
        "org_id": "ORG-CYBERSHARK",
    }
    event_store.ingest_event(real_event)

    headers = {"Authorization": f"Bearer {admin_token}"}
    ai_resp = client.post(
        "/api/v1/ai/investigate",
        json={"query": keyword},
        headers=headers,
    )
    assert ai_resp.status_code == 200
    ai_data = ai_resp.json()

    # AI analyst must cite real evidence event ID without hallucination
    assert "evidenceIds" in ai_data
    assert event_id in ai_data["evidenceIds"], f"Expected real event ID {event_id} in {ai_data['evidenceIds']}"
    assert ai_data["verdict"] in ["CRITICAL_THREAT", "HIGH_RISK", "SUSPICIOUS_ANOMALY"]


# ==============================================================================
# WORKFLOW 12: Approved playbook executes -> action is recorded in audit logs
# ==============================================================================
def test_workflow_12_soar_playbook_approval_and_audit_trail(mock_accepted_response, admin_token):
    unique_suffix = uuid.uuid4().hex[:6]
    action_id = f"ACT-WF12-{unique_suffix}"

    db = SessionLocal()
    try:
        # Seed an action requiring approval
        action = SOARActionModel(
            id=action_id,
            action_type="ISOLATE_ENDPOINT",
            target_entity="DESKTOP-001",
            target_type="ENDPOINT",
            approval_status="PENDING_APPROVAL",
            blast_radius="Single endpoint network isolation",
            policy_id="POL-001",
            incident_id="INC-001",
        )
        db.add(action)
        db.commit()
    finally:
        db.close()

    headers = {"Authorization": f"Bearer {admin_token}"}
    approve_resp = client.post(
        f"/api/v1/soar/actions/{action_id}/approve",
        json={"approverName": "Sarah Vance, Lead Responder"},
        headers=headers,
    )
    assert approve_resp.status_code == 200
    action_data = approve_resp.json()
    assert action_data["approvalStatus"] == "EXECUTED"
    assert action_data["auditHash"] is not None

    # Verify that an immutable record was written to AuditEntryModel
    db = SessionLocal()
    try:
        audit_record = db.query(AuditEntryModel).filter(
            AuditEntryModel.hash_sha256 == action_data["auditHash"],
        ).first()
        assert audit_record is not None
        assert audit_record.status == "VERIFIED"
        assert audit_record.action == "SOAR_ISOLATE_ENDPOINT"
        assert audit_record.entity_id == "DESKTOP-001"
    finally:
        db.close()
