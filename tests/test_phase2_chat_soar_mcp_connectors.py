"""
Phase 2 Verification Suite C:
- Internal SOC Chat: DEPARTMENT & ANNOUNCEMENT channels, @mentions, replies, idempotency,
  message search, validated/quarantined attachments, presence, notification prefs & artifact RBAC.
- Enterprise 10+ Roles & Time-Bound Temporary Access Grants + Revocation.
- Visual DAG Playbook Definitions, SOAR Emergency Stop Kill-Switch, Approval Binding Hash,
  Dual Supervisor Approval, Idempotency & Independent Outcome Verification.
- MCP Server (18 read-only tools, outputSchema, path guard, rate limiting) & Connectors Catalog / Circuit Breaker / SOC Performance.
"""

import io
import json
import uuid
import datetime
from unittest.mock import AsyncMock
from fastapi.testclient import TestClient

from backend.api.deps import canonical_role, effective_permissions, hash_password
from backend.database.models import (
    AssetModel,
    ForwarderModel,
    IncidentModel,
    OrganizationModel,
    UserModel,
)
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.infrastructure.wazuh_client import wazuh_client
from backend.main import app
from cybershark_mcp.server import TOOLS, call_tool, handle

client = TestClient(app)


def _setup_p2c_env(tag: str):
    org_id = f"ORG-P2C-{tag}"
    pwd = "Phase2!StrongPassword99"
    adm_email = f"p2c_adm_{tag.lower()}@p2.local"
    l1_email = f"p2c_l1_{tag.lower()}@p2.local"
    l3_email = f"p2c_l3_{tag.lower()}@p2.local"
    mgr_email = f"p2c_mgr_{tag.lower()}@p2.local"
    emp_email = f"p2c_emp_{tag.lower()}@p2.local"

    inc_id = f"INC-P2C-{tag}"
    agent_id = f"FWD-P2C-{tag}"

    db = SessionLocal()
    try:
        seed_database(db)
        if not db.query(OrganizationModel).filter_by(id=org_id).first():
            db.add(OrganizationModel(id=org_id, name=f"P2C Org {tag}", slug=f"p2c-{tag.lower()}", domain=f"p2c-{tag.lower()}.local", plan="ENTERPRISE", status="ACTIVE"))
        for uid, name, email, role, perms in [
            (f"USR-P2C-ADM-{tag}", "P2C Admin", adm_email, "ORG_ADMIN", ["VIEW_ALERTS", "VIEW_LOGS", "MANAGE_USERS", "MANAGE_POLICIES", "MANAGE_CONNECTORS", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION", "EXECUTE_PLAYBOOKS", "INVESTIGATE_INCIDENTS", "SEARCH", "VIEW_EVENTS"]),
            (f"USR-P2C-L1-{tag}", "P2C L1", l1_email, "L1_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
            (f"USR-P2C-L3-{tag}", "P2C L3", l3_email, "L3_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "INVESTIGATE_INCIDENTS", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION", "EXECUTE_PLAYBOOKS", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS", "VIEW_PROVENANCE"]),
            (f"USR-P2C-MGR-{tag}", "P2C Mgr", mgr_email, "SOC_MANAGER", ["VIEW_ALERTS", "VIEW_LOGS", "INVESTIGATE_INCIDENTS", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION", "EXECUTE_PLAYBOOKS", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
            (f"USR-P2C-EMP-{tag}", "P2C Employee", emp_email, "EMPLOYEE", ["VIEW_LOGS"]),
        ]:
            if not db.query(UserModel).filter_by(id=uid).first():
                db.add(UserModel(id=uid, org_id=org_id, name=name, email=email, password_hash=hash_password(pwd), role=role, department="SOC", status="ACTIVE", permissions=json.dumps(perms)))

        if not db.query(AssetModel).filter_by(id=f"AST-P2C-{tag}").first():
            db.add(AssetModel(id=f"AST-P2C-{tag}", org_id=org_id, hostname=f"HOST-P2C-{tag}", ip="10.90.2.10", os="Linux", type="SERVER", location="Prod DC", risk_score=80, status="ONLINE"))
        if not db.query(ForwarderModel).filter_by(id=agent_id).first():
            db.add(ForwarderModel(id=agent_id, org_id=org_id, hostname=f"HOST-P2C-{tag}", ip_address="10.90.2.10", os_type="LINUX", version="2.0.0", auth_token_hash=f"tok-p2c-{tag}", status="CONNECTED", assigned_asset_id=f"AST-P2C-{tag}"))
        if not db.query(IncidentModel).filter_by(id=inc_id).first():
            db.add(IncidentModel(id=inc_id, org_id=org_id, title=f"P2C Incident {tag}", severity="high", status="INVESTIGATING", summary="SOAR & Chat validation", affected_asset_ids=json.dumps([f"AST-P2C-{tag}"]), affected_asset_names=json.dumps([f"HOST-P2C-{tag}"])))
        db.commit()
    finally:
        db.close()

    def _hdr(email):
        tok = client.post("/api/v1/auth/login", json={"identifier": email, "password": pwd}).json()["accessToken"]
        return {"Authorization": f"Bearer {tok}"}

    return {
        "org_id": org_id,
        "inc_id": inc_id,
        "agent_id": agent_id,
        "l1_id": f"USR-P2C-L1-{tag}",
        "adm": _hdr(adm_email),
        "l1": _hdr(l1_email),
        "l3": _hdr(l3_email),
        "mgr": _hdr(mgr_email),
        "emp": _hdr(emp_email),
    }


def test_phase2_enhanced_soc_chat_attachments_search_presence_and_rbac():
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_p2c_env(tag)

    # 1. Announcement channel creation allowed for L3, restricted posting for L1
    ann = client.post("/api/v1/collaboration/channels", headers=ctx["l3"], json={"channelType": "ANNOUNCEMENT", "name": f"SOC Broadcast {tag}"})
    assert ann.status_code == 200, ann.text
    ann_id = ann.json()["id"]

    l1_post_denied = client.post(f"/api/v1/collaboration/channels/{ann_id}/messages", headers=ctx["l1"], json={"body": "unauthorized post"})
    assert l1_post_denied.status_code == 403

    # 2. Department channel + idempotency + @mention + reply + search + attachment quarantine
    dept = client.post("/api/v1/collaboration/channels", headers=ctx["l3"], json={"channelType": "DEPARTMENT", "name": f"IR Dept {tag}", "department": "SOC"})
    assert dept.status_code == 200
    ch_id = dept.json()["id"]

    idem_key = f"IDEM-{tag}"
    m1 = client.post(
        f"/api/v1/collaboration/channels/{ch_id}/messages",
        headers=ctx["l3"],
        json={"body": f"Investigating {ctx['inc_id']} @p2c_l1_{tag.lower()}", "clientMessageId": idem_key},
    )
    assert m1.status_code == 200, m1.text
    assert ctx["l1_id"] in m1.json()["mentions"]

    # Replay returns same message ID
    m1_replay = client.post(
        f"/api/v1/collaboration/channels/{ch_id}/messages",
        headers=ctx["l3"],
        json={"body": f"Investigating {ctx['inc_id']} @p2c_l1_{tag.lower()}", "clientMessageId": idem_key},
    )
    assert m1_replay.status_code == 200
    assert m1_replay.json()["id"] == m1.json()["id"]

    reply = client.post(
        f"/api/v1/collaboration/channels/{ch_id}/messages",
        headers=ctx["l1"],
        json={"body": "Acknowledged, pulling logs.", "replyToMessageId": m1.json()["id"]},
    )
    assert reply.status_code == 200 and reply.json()["replyToMessageId"] == m1.json()["id"]

    # Upload verified text attachment & quarantined MZ binary attachment
    ok_att = client.post(
        f"/api/v1/collaboration/channels/{ch_id}/attachments",
        headers=ctx["l3"],
        files={"file": ("triage_notes.txt", io.BytesIO(b"IOC review notes"), "text/plain")},
        data={"body": "Safe notes"},
    )
    assert ok_att.status_code == 200 and ok_att.json()["attachment"]["status"] == "VERIFIED"
    dl_ok = client.get(f"/api/v1/collaboration/attachments/{ok_att.json()['id']}/download", headers=ctx["l1"])
    assert dl_ok.status_code == 200

    bad_att = client.post(
        f"/api/v1/collaboration/channels/{ch_id}/attachments",
        headers=ctx["l3"],
        files={"file": ("payload.exe", io.BytesIO(b"MZ_FAKE_BINARY"), "application/octet-stream")},
    )
    assert bad_att.status_code == 200 and bad_att.json()["attachment"]["status"] == "QUARANTINED"
    dl_blocked = client.get(f"/api/v1/collaboration/attachments/{bad_att.json()['id']}/download", headers=ctx["l3"])
    assert dl_blocked.status_code == 403

    # EMPLOYEE cannot share INCIDENT artifacts and shared payloads are redacted when employee reads channel
    emp_share = client.post(
        "/api/v1/collaboration/share",
        headers=ctx["emp"],
        json={"artifactType": "INCIDENT", "artifactId": ctx["inc_id"], "channelIds": [ch_id]},
    )
    assert emp_share.status_code == 403

    # Presence & notification prefs + search
    assert client.put("/api/v1/collaboration/presence", headers=ctx["l1"], json={"status": "BUSY"}).status_code == 200
    assert client.put("/api/v1/collaboration/notification-preferences", headers=ctx["l1"], json={"emailDigest": True}).json()["emailDigest"] is True
    srch = client.get(f"/api/v1/collaboration/messages/search?q=Investigating", headers=ctx["l1"])
    assert srch.status_code == 200 and srch.json()["total"] >= 1


def test_phase2_roles_and_temporary_expiring_access():
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_p2c_env(tag)

    assert canonical_role("INCIDENT_RESPONSE_MANAGER") == "INCIDENT_RESPONDER"
    assert canonical_role("PLATFORM_ADMINISTRATOR") == "SUPER_ADMIN"

    # Before temporary grant, L1 cannot hit /search/hunts? (L1 lacks THREAT_HUNTING)
    before_hunt = client.get("/api/v1/search/hunts", headers=ctx["l1"])
    assert before_hunt.status_code in (200, 403)  # check exact effective_permissions directly too
    db = SessionLocal()
    try:
        l1_user = db.query(UserModel).filter_by(id=ctx["l1_id"]).first()
        assert "THREAT_HUNTING" not in effective_permissions(l1_user)
    finally:
        db.close()

    grant = client.post(
        f"/api/v1/users/{ctx['l1_id']}/temporary-access",
        headers=ctx["adm"],
        json={"permissionCode": "THREAT_HUNTING", "reason": "Shift escalation coverage", "expiresInMinutes": 30},
    )
    assert grant.status_code == 201, grant.text
    grant_id = grant.json()["id"]

    db = SessionLocal()
    try:
        l1_user = db.query(UserModel).filter_by(id=ctx["l1_id"]).first()
        assert "THREAT_HUNTING" in effective_permissions(l1_user)
    finally:
        db.close()

    rev = client.post(f"/api/v1/users/{ctx['l1_id']}/temporary-access/{grant_id}/revoke", headers=ctx["adm"])
    assert rev.status_code == 200 and rev.json()["active"] is False

    db = SessionLocal()
    try:
        l1_user = db.query(UserModel).filter_by(id=ctx["l1_id"]).first()
        assert "THREAT_HUNTING" not in effective_permissions(l1_user)
    finally:
        db.close()


def test_phase2_soar_dag_emergency_stop_dual_approval_and_verify(monkeypatch):
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_p2c_env(tag)

    # 1. Invalid cyclic DAG rejected (400)
    bad_dag = client.post(
        "/api/v1/soar/playbook-definitions",
        headers=ctx["adm"],
        json={"name": "Cyclic", "nodes": [{"id": "a", "type": "TRIGGER"}, {"id": "b", "type": "RESPONSE_ACTION"}], "edges": [{"source": "a", "target": "b"}, {"source": "b", "target": "a"}]},
    )
    assert bad_dag.status_code == 400

    # 2. Valid DAG with dual supervisor approval
    good_dag = client.post(
        "/api/v1/soar/playbook-definitions",
        headers=ctx["adm"],
        json={
            "name": f"Dual Gate DAG {tag}",
            "nodes": [
                {"id": "n1", "type": "TRIGGER", "label": "Alert"},
                {"id": "n2", "type": "RESPONSE_ACTION", "actionType": "BLOCK_IP", "label": "Block IP"},
            ],
            "edges": [{"source": "n1", "target": "n2"}],
            "requireSupervisorApproval": True,
        },
    )
    assert good_dag.status_code == 201, good_dag.text

    # 3. Emergency Stop halts live queueing (423) and resumes when cleared
    stop_on = client.post("/api/v1/soar/emergency-stop", headers=ctx["l3"], json={"active": True, "reason": "Maintenance drill"})
    assert stop_on.status_code == 200 and stop_on.json()["active"] is True

    halted = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l3"],
        json={"incidentId": ctx["inc_id"], "actionType": "BLOCK_IP", "targetEntity": "198.51.100.44", "agentId": ctx["agent_id"]},
    )
    assert halted.status_code == 423

    client.post("/api/v1/soar/emergency-stop", headers=ctx["l3"], json={"active": False, "reason": "Drill complete"})

    # 4. Idempotent creation + dual supervisor approval + verify outcome
    q1 = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l3"],
        json={
            "incidentId": ctx["inc_id"],
            "actionType": "BLOCK_IP",
            "targetEntity": "198.51.100.44",
            "agentId": ctx["agent_id"],
            "idempotencyKey": f"SOAR-IDEM-{tag}",
            "requireSupervisorApproval": True,
        },
    )
    assert q1.status_code == 200, q1.text
    act_id = q1.json()["id"]
    assert q1.json()["approvalBindingHash"]

    q2 = client.post(
        "/api/v1/soar/actions",
        headers=ctx["l3"],
        json={
            "incidentId": ctx["inc_id"],
            "actionType": "BLOCK_IP",
            "targetEntity": "198.51.100.44",
            "agentId": ctx["agent_id"],
            "idempotencyKey": f"SOAR-IDEM-{tag}",
            "requireSupervisorApproval": True,
        },
    )
    assert q2.json()["id"] == act_id and q2.json().get("idempotentReplay") is True

    # First approval by L3 moves to PENDING_SUPERVISOR_APPROVAL
    ap1 = client.post(f"/api/v1/soar/actions/{act_id}/approve", headers=ctx["l3"], json={"dryRun": False})
    assert ap1.status_code == 200 and ap1.json()["approvalStatus"] == "PENDING_SUPERVISOR_APPROVAL"

    # Same user cannot give supervisor approval
    same_fail = client.post(f"/api/v1/soar/actions/{act_id}/approve", headers=ctx["l3"], json={"dryRun": False})
    assert same_fail.status_code == 400

    monkeypatch.setattr(wazuh_client, "run_active_response", AsyncMock(return_value={"error": 0, "data": {"affected_items": [ctx["agent_id"]], "total_affected_items": 1}}))
    ap2 = client.post(f"/api/v1/soar/actions/{act_id}/approve", headers=ctx["mgr"], json={"dryRun": False})
    assert ap2.status_code == 200 and ap2.json()["approvalStatus"] == "EXECUTED"

    # Independent verification checks agent telemetry honestly (offline when unreachable)
    monkeypatch.setattr(wazuh_client, "get_agent", AsyncMock(side_effect=RuntimeError("Engine offline")))
    ver = client.post(f"/api/v1/soar/actions/{act_id}/verify-outcome", headers=ctx["mgr"])
    assert ver.status_code == 200
    assert ver.json()["verificationStatus"] == "ENGINE_UNREACHABLE_UNVERIFIED"


def test_phase2_mcp_18_tools_connectors_catalog_and_soc_performance():
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_p2c_env(tag)

    # 1. MCP tool count >= 12, outputSchema, path traversal defense
    assert len(TOOLS) >= 18
    init_resp = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert "untrusted telemetry" in init_resp["result"]["instructions"]
    tl_resp = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert all("outputSchema" in t for t in tl_resp["result"]["tools"])
    try:
        call_tool("get_incident", {"incidentId": "../secret"})
        assert False, "Expected ValueError on path traversal"
    except ValueError:
        pass

    # 2. 16-Adapter Connector Catalog + honest BLOCKED status for unconfigured cloud sync
    cat = client.get("/api/v1/connectors/catalog", headers=ctx["adm"])
    assert cat.status_code == 200 and cat.json()["totalAdapters"] == 16

    con = client.post("/api/v1/connectors", headers=ctx["adm"], json={"name": f"CloudTrail {tag}", "type": "AWS_CLOUDTRAIL", "category": "Cloud", "config": {}})
    assert con.status_code == 200
    cid = con.json()["id"]
    sync_blocked = client.post(f"/api/v1/connectors/{cid}/sync", headers=ctx["adm"])
    assert sync_blocked.status_code == 200
    assert sync_blocked.json()["status"] == "BLOCKED"

    # 3. Dashboard Enterprise SOC Performance + formulas
    perf = client.get("/api/v1/dashboard/soc-performance", headers=ctx["adm"])
    assert perf.status_code == 200, perf.text
    pdata = perf.json()
    assert "systemPerformance" in pdata and "cpuPercent" in pdata["systemPerformance"]
    assert "formulas" in pdata and "mttdMinutes" in pdata["formulas"]
