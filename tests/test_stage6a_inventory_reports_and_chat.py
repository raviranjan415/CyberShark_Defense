"""
Stage 6A Verification Suite:
1. Per-Investigation AI Inventory Reports (tier-gated L1/L2/L3/SOC_MANAGER allowance + self-allowance)
2. Grounded synthesis strictly from verified DB history, live CyberShark inventory, CVEs, DFIR SHA-256 & SOAR
3. Pluggable external AI provider synthesis (`httpx`) + timeout fallback + MD/JSON/PDF CyberShark exports (0 Wazuh leaks)
4. Internal SOC Chat & Secure Artifact Sharing Channel (DM deduplication, Team, Investigation war-room, /share, unread/read)
5. Strict multi-tenant isolation & SHA-256 hash-chained audit ledger integrity
"""

import json
import uuid
import datetime
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.config import settings
from backend.database.models import (
    AssetModel,
    AuditEntryModel,
    EvidenceModel,
    ForwarderModel,
    IncidentModel,
    InvestigationModel,
    OrganizationModel,
    SOARActionModel,
    UserModel,
    VulnerabilityModel,
)
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.infrastructure.wazuh_client import wazuh_client
from backend.main import app


client = TestClient(app)


def _setup_stage6a_env(tag: str):
    org_a = f"ORG-S6A-A-{tag}"
    org_b = f"ORG-S6A-B-{tag}"
    pwd = "Stage6A!StrongPassword99"

    users_spec = [
        (f"USR-S6A-L1-{tag}", org_a, f"L1 Analyst {tag}", f"l1_{tag.lower()}@s6a.local", "L1_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
        (f"USR-S6A-L2-{tag}", org_a, f"L2 Analyst {tag}", f"l2_{tag.lower()}@s6a.local", "L2_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS", "VIEW_AUDIT"]),
        (f"USR-S6A-L3-{tag}", org_a, f"L3 Lead {tag}", f"l3_{tag.lower()}@s6a.local", "L3_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS", "SOAR_APPROVE_ACTION", "VIEW_AUDIT", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
        (f"USR-S6A-MGR-{tag}", org_a, f"SOC Manager {tag}", f"mgr_{tag.lower()}@s6a.local", "SOC_MANAGER", ["VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS", "SOAR_APPROVE_ACTION", "VIEW_AUDIT", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
        (f"USR-S6A-AUD-{tag}", org_a, f"Auditor {tag}", f"aud_{tag.lower()}@s6a.local", "AUDITOR", ["VIEW_AUDIT", "VIEW_LOGS", "GENERATE_REPORTS"]),
        (f"USR-S6A-B-{tag}", org_b, f"OrgB L3 {tag}", f"orgb_{tag.lower()}@s6b.local", "L3_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "INVESTIGATE_INCIDENTS", "VIEW_AUDIT", "GENERATE_REPORTS"]),
    ]

    asset_id = f"AST-S6A-{tag}"
    agent_id = "601"
    hostname = f"FIN-APP-{tag}"
    host_ip = "10.60.10.15"
    attacker_ip = "198.51.100.77"

    inc_current_id = f"INC-S6A-CUR-{tag}"
    inc_hist_id = f"INC-S6A-HIST-{tag}"
    ev_id = f"EV-S6A-{tag}"
    soar_id = f"SOAR-S6A-{tag}"
    vuln_id = f"VULN-S6A-{tag}"
    inv_id = f"INV-S6A-{tag}"

    db = SessionLocal()
    try:
        seed_database(db)
        for oid, oname, slug in [
            (org_a, f"Stage6A Org A {tag}", f"s6a-a-{tag.lower()}"),
            (org_b, f"Stage6A Org B {tag}", f"s6a-b-{tag.lower()}"),
        ]:
            if not db.query(OrganizationModel).filter(OrganizationModel.id == oid).first():
                db.add(OrganizationModel(id=oid, name=oname, slug=slug, domain=f"{slug}.local", plan="ENTERPRISE", status="ACTIVE"))

        for uid, oid, name, email, role, perms in users_spec:
            if not db.query(UserModel).filter(UserModel.id == uid).first():
                db.add(
                    UserModel(
                        id=uid,
                        org_id=oid,
                        name=name,
                        email=email,
                        password_hash=hash_password(pwd),
                        role=role,
                        department="SOC",
                        status="ACTIVE",
                        permissions=json.dumps(perms),
                    )
                )

        if not db.query(AssetModel).filter(AssetModel.id == asset_id).first():
            db.add(
                AssetModel(
                    id=asset_id,
                    org_id=org_a,
                    hostname=hostname,
                    ip=host_ip,
                    os="Ubuntu 22.04.4 LTS",
                    type="SERVER",
                    location="Prod DC",
                    risk_score=88,
                    evidence_trust_score=95,
                    status="ONLINE",
                )
            )

        if not db.query(ForwarderModel).filter(ForwarderModel.id == f"FW-{tag}").first():
            db.add(
                ForwarderModel(
                    id=f"FW-{tag}",
                    org_id=org_a,
                    hostname=hostname,
                    ip_address=host_ip,
                    os_type="LINUX",
                    version="2.0.0",
                    auth_token_hash=f"tok-s6a-{tag}",
                    status="TELEMETRY_ACTIVE",
                    assigned_asset_id=asset_id,
                    collector_status_json=json.dumps({"engineAgentId": agent_id}),
                )
            )

        now = datetime.datetime.now(datetime.timezone.utc)
        if not db.query(IncidentModel).filter(IncidentModel.id == inc_hist_id).first():
            db.add(
                IncidentModel(
                    id=inc_hist_id,
                    org_id=org_a,
                    title=f"Prior SSH Spray against {hostname}",
                    severity="high",
                    status="RESOLVED",
                    confidence=90.0,
                    assigned_analyst=f"L2 Analyst {tag}",
                    affected_asset_ids=json.dumps([asset_id]),
                    affected_asset_names=json.dumps([hostname]),
                    attacker_ips=json.dumps([attacker_ip]),
                    mitre_techniques=json.dumps(["T1110"]),
                    summary="Historical brute-force campaign targeting the same finance node.",
                    created_at=now - datetime.timedelta(days=5),
                )
            )

        if not db.query(IncidentModel).filter(IncidentModel.id == inc_current_id).first():
            db.add(
                IncidentModel(
                    id=inc_current_id,
                    org_id=org_a,
                    title=f"Active PowerShell C2 & Credential Access on {hostname}",
                    severity="critical",
                    status="IN_PROGRESS",
                    confidence=96.0,
                    assigned_analyst=f"L2 Analyst {tag}",
                    affected_asset_ids=json.dumps([asset_id]),
                    affected_asset_names=json.dumps([hostname]),
                    attacker_ips=json.dumps([attacker_ip]),
                    mitre_techniques=json.dumps(["T1059.001", "T1078"]),
                    evidence_ids=json.dumps([ev_id]),
                    summary="Active post-exploitation beacon detected on production finance host.",
                    created_at=now,
                )
            )

        ev_sha = "a" * 64
        if not db.query(EvidenceModel).filter(EvidenceModel.id == ev_id).first():
            db.add(
                EvidenceModel(
                    id=ev_id,
                    org_id=org_a,
                    source_identity=f"CyberShark FIM Collector ({hostname})",
                    source_type="ForensicAgent",
                    content_hash_sha256=ev_sha,
                    trust_score=97.0,
                    integrity_verified=True,
                    associated_incidents=json.dumps([inc_current_id]),
                    associated_assets=json.dumps([asset_id]),
                    summary="Captured /etc/sudoers and volatile process snapshot.",
                )
            )

        if not db.query(SOARActionModel).filter(SOARActionModel.id == soar_id).first():
            db.add(
                SOARActionModel(
                    id=soar_id,
                    org_id=org_a,
                    title=f"Block Attacker IP {attacker_ip}",
                    action_type="BLOCK_IP",
                    target_entity=attacker_ip,
                    target_type="NETWORK",
                    incident_id=inc_current_id,
                    approval_status="EXECUTED",
                    approved_by=f"L3 Lead {tag}",
                )
            )

        if not db.query(VulnerabilityModel).filter(VulnerabilityModel.id == vuln_id).first():
            db.add(
                VulnerabilityModel(
                    id=vuln_id,
                    org_id=org_a,
                    cve_id="CVE-2024-38077",
                    title="Remote Code Execution Vulnerability in Service Stack",
                    description="Critical severity flaw affecting host service.",
                    cvss_score=9.8,
                    severity="critical",
                    affected_asset_ids=json.dumps([asset_id]),
                    affected_asset_names=json.dumps([hostname]),
                    remediation_plan="Apply vendor security patch immediately.",
                )
            )

        if not db.query(InvestigationModel).filter(InvestigationModel.id == inv_id).first():
            db.add(
                InvestigationModel(
                    id=inv_id,
                    org_id=org_a,
                    title=f"War-Room Case {hostname}",
                    status="IN_PROGRESS",
                    priority="CRITICAL",
                    assigned_analyst=f"L2 Analyst {tag}",
                    incident_ids=json.dumps([inc_current_id]),
                    evidence_ids=json.dumps([ev_id]),
                    notes_json=json.dumps([{"author": f"L2 Analyst {tag}", "note": "Confirmed outbound beacon to 198.51.100.77"}]),
                )
            )
        db.commit()
    finally:
        db.close()

    tokens = {}
    for uid, oid, name, email, role, _ in users_spec:
        res = client.post("/api/v1/auth/login", json={"identifier": email, "password": pwd})
        assert res.status_code == 200, res.text
        tokens[uid] = res.json()["token"]

    def _hdr(uid: str):
        return {"Authorization": f"Bearer {tokens[uid]}"}

    return {
        "org_a": org_a,
        "org_b": org_b,
        "inv_id": inv_id,
        "inc_current_id": inc_current_id,
        "inc_hist_id": inc_hist_id,
        "ev_id": ev_id,
        "ev_sha": ev_sha,
        "hostname": hostname,
        "attacker_ip": attacker_ip,
        "l1_id": f"USR-S6A-L1-{tag}",
        "l2_id": f"USR-S6A-L2-{tag}",
        "l3_id": f"USR-S6A-L3-{tag}",
        "mgr_id": f"USR-S6A-MGR-{tag}",
        "aud_id": f"USR-S6A-AUD-{tag}",
        "orgb_id": f"USR-S6A-B-{tag}",
        "l1_headers": _hdr(f"USR-S6A-L1-{tag}"),
        "l2_headers": _hdr(f"USR-S6A-L2-{tag}"),
        "l3_headers": _hdr(f"USR-S6A-L3-{tag}"),
        "mgr_headers": _hdr(f"USR-S6A-MGR-{tag}"),
        "aud_headers": _hdr(f"USR-S6A-AUD-{tag}"),
        "orgb_headers": _hdr(f"USR-S6A-B-{tag}"),
    }


def _mock_syscollector_responses(monkeypatch):
    monkeypatch.setattr(
        wazuh_client,
        "get_agent_os",
        AsyncMock(return_value={"data": {"affected_items": [{"os": {"name": "Ubuntu Wazuh Host", "version": "22.04"}, "architecture": "x86_64"}]}}),
    )
    monkeypatch.setattr(
        wazuh_client,
        "get_agent_hardware",
        AsyncMock(return_value={"data": {"affected_items": [{"cpu": {"cores": 8}, "ram": {"total": 16384}}]}}),
    )
    monkeypatch.setattr(
        wazuh_client,
        "get_agent_packages",
        AsyncMock(return_value={"data": {"affected_items": [{"name": "openssl", "version": "3.0.2"}, {"name": "wazuh-agent", "version": "4.7.0"}]}}),
    )
    monkeypatch.setattr(
        wazuh_client,
        "get_agent_ports",
        AsyncMock(return_value={"data": {"affected_items": [{"local": {"port": 443, "ip": "0.0.0.0"}, "protocol": "tcp"}]}}),
    )
    monkeypatch.setattr(
        wazuh_client,
        "get_agent_processes",
        AsyncMock(return_value={"data": {"affected_items": [{"name": "python3", "pid": 1234}]}}),
    )
    monkeypatch.setattr(wazuh_client, "get_agent_netiface", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_netaddr", AsyncMock(return_value={"data": {"affected_items": []}}))
    monkeypatch.setattr(wazuh_client, "get_agent_hotfixes", AsyncMock(return_value={"data": {"affected_items": []}}))


def test_tier_gated_ai_inventory_report_workflow_and_exports(monkeypatch):
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_stage6a_env(tag)
    _mock_syscollector_responses(monkeypatch)

    inv_id = ctx["inv_id"]

    # 1. L1 tries allowNow=True for an L2_ANALYST report -> MUST 403
    denied_self = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/request",
        headers=ctx["l1_headers"],
        json={"requiredLevel": "L2_ANALYST", "allowNow": True},
    )
    assert denied_self.status_code == 403, denied_self.text

    # 2. L1 requests L2_ANALYST-gated report -> created in PENDING_ALLOWANCE
    req_res = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/request",
        headers=ctx["l1_headers"],
        json={"requiredLevel": "L2_ANALYST", "historyWindowDays": 30},
    )
    assert req_res.status_code == 200, req_res.text
    rep = req_res.json()
    rep_id = rep["id"]
    assert rep["status"] == "PENDING_ALLOWANCE"
    assert rep["requiredLevel"] == "L2_ANALYST"

    # 3. L1 attempting /allow on L2 report -> MUST 403
    l1_allow = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/allow",
        headers=ctx["l1_headers"],
        json={"allowanceNote": "L1 attempt"},
    )
    assert l1_allow.status_code == 403, l1_allow.text

    # 4. AUDITOR attempting /allow even on an L1_ANALYST report -> MUST 403
    l1_req = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/request",
        headers=ctx["l1_headers"],
        json={"requiredLevel": "L1_ANALYST", "allowNow": False},
    )
    assert l1_req.status_code == 200
    aud_allow = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/{l1_req.json()['id']}/allow",
        headers=ctx["aud_headers"],
    )
    assert aud_allow.status_code == 403, aud_allow.text

    # 5. L2 Analyst allows & generates L2_ANALYST report -> succeeds cleanly
    l2_allow = client.post(
        f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/allow",
        headers=ctx["l2_headers"],
        json={"allowanceNote": "Verified by Tier-2 SOC"},
    )
    assert l2_allow.status_code == 200, l2_allow.text
    gen = l2_allow.json()
    assert gen["status"] == "GENERATED"
    assert gen["allowedByRole"] == "L2_ANALYST"
    assert len(gen["reportSha256"]) == 64
    assert ctx["inc_hist_id"] in gen["reportMarkdown"]
    assert ctx["ev_sha"] in gen["reportMarkdown"]
    assert gen["historySummary"]["correlatedHistoricalIncidentCount"] >= 1
    assert gen["inventorySnapshot"]["engineConnected"] is True
    assert "wazuh" not in gen["reportMarkdown"].lower()
    assert "wazuh" not in json.dumps(gen).lower()

    # 6. Any SOC tier (L1, L2, L3, SOC_MANAGER) allowing at their own level works cleanly
    for hdr, tier in [
        (ctx["l1_headers"], "L1_ANALYST"),
        (ctx["l2_headers"], "L2_ANALYST"),
        (ctx["l3_headers"], "L3_ANALYST"),
        (ctx["mgr_headers"], "SOC_MANAGER"),
    ]:
        own_res = client.post(
            f"/api/v1/investigations/{inv_id}/inventory-reports/request",
            headers=hdr,
            json={"requiredLevel": tier, "allowNow": True},
        )
        assert own_res.status_code == 200, f"{tier}: {own_res.text}"
        assert own_res.json()["status"] == "GENERATED"

    # 7. Export formats (.md, .json, .pdf) with SHA-256 header & zero Wazuh strings
    for fmt, ctype_sub in [("md", "text/markdown"), ("json", "application/json"), ("pdf", "application/pdf")]:
        exp = client.get(
            f"/api/v1/investigations/{inv_id}/inventory-reports/{rep_id}/export?format={fmt}",
            headers=ctx["l2_headers"],
        )
        assert exp.status_code == 200, exp.text
        assert ctype_sub in exp.headers["content-type"]
        assert exp.headers["x-cybershark-report-sha256"] == gen["reportSha256"]
        if fmt == "pdf":
            assert exp.content.startswith(b"%PDF")
        else:
            assert "wazuh" not in exp.text.lower()
            assert "cybershark defense" in exp.text.lower()


def test_external_ai_provider_online_and_timeout_fallback(monkeypatch):
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_stage6a_env(tag)
    _mock_syscollector_responses(monkeypatch)

    prev_provider = settings.AI_REPORT_PROVIDER
    prev_url = settings.AI_API_URL
    prev_key = settings.AI_API_KEY
    try:
        settings.AI_REPORT_PROVIDER = "openai"
        settings.AI_API_URL = "https://mock-llm.internal/v1/chat/completions"
        settings.AI_API_KEY = "sk-stage6a-test"

        async def _mock_ok_post(self, url, **kwargs):
            req = httpx.Request("POST", url)
            return httpx.Response(
                200,
                request=req,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": f"## AI Synthesis\nHost `{ctx['hostname']}` analyzed alongside wazuh sensor state and `{ctx['inc_hist_id']}`."
                            }
                        }
                    ]
                },
            )

        monkeypatch.setattr(httpx.AsyncClient, "post", _mock_ok_post)
        res_ok = client.post(
            f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/request",
            headers=ctx["l3_headers"],
            json={"requiredLevel": "L3_ANALYST", "allowNow": True},
        )
        assert res_ok.status_code == 200, res_ok.text
        data_ok = res_ok.json()
        assert data_ok["status"] == "GENERATED"
        assert data_ok["aiProviderUsed"] == "openai"
        assert "wazuh" not in data_ok["reportMarkdown"].lower()
        assert "cybershark engine" in data_ok["reportMarkdown"].lower()

        async def _mock_timeout_post(self, url, **kwargs):
            raise httpx.TimeoutException("Simulated LLM timeout")

        monkeypatch.setattr(httpx.AsyncClient, "post", _mock_timeout_post)
        res_fb = client.post(
            f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/request",
            headers=ctx["l3_headers"],
            json={"requiredLevel": "L3_ANALYST", "allowNow": True},
        )
        assert res_fb.status_code == 200, res_fb.text
        data_fb = res_fb.json()
        assert data_fb["status"] == "GENERATED"
        assert data_fb["aiProviderUsed"] == "openai_fallback_grounded_local"
        assert ctx["ev_sha"] in data_fb["reportMarkdown"]
    finally:
        settings.AI_REPORT_PROVIDER = prev_provider
        settings.AI_API_URL = prev_url
        settings.AI_API_KEY = prev_key


def test_internal_soc_chat_channels_direct_sharing_and_unread(monkeypatch):
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_stage6a_env(tag)
    _mock_syscollector_responses(monkeypatch)

    # 1. List collaborators in Org A (must NOT expose Org B user)
    u_res = client.get("/api/v1/collaboration/users", headers=ctx["l2_headers"])
    assert u_res.status_code == 200, u_res.text
    uid_set = {u["id"] for u in u_res.json()}
    assert ctx["l1_id"] in uid_set
    assert ctx["l3_id"] in uid_set
    assert ctx["orgb_id"] not in uid_set

    # 2. Create 1-to-1 DIRECT channel L2 <-> L1 and verify deduplication
    dm1 = client.post(
        "/api/v1/collaboration/channels",
        headers=ctx["l2_headers"],
        json={"channelType": "DIRECT", "recipientUserId": ctx["l1_id"]},
    )
    assert dm1.status_code == 200, dm1.text
    dm_id = dm1.json()["id"]

    dm2 = client.post(
        "/api/v1/collaboration/channels",
        headers=ctx["l1_headers"],
        json={"channelType": "DIRECT", "recipientUserId": ctx["l2_id"]},
    )
    assert dm2.status_code == 200, dm2.text
    assert dm2.json()["id"] == dm_id

    # 3. Create TEAM & INVESTIGATION war-room channels
    team_ch = client.post(
        "/api/v1/collaboration/channels",
        headers=ctx["l3_headers"],
        json={"channelType": "TEAM", "name": f"Tier-2/3 Triage {tag}"},
    )
    assert team_ch.status_code == 200, team_ch.text

    war_room = client.post(
        "/api/v1/collaboration/channels",
        headers=ctx["l2_headers"],
        json={
            "channelType": "INVESTIGATION",
            "name": f"War-Room {ctx['inv_id']}",
            "investigationId": ctx["inv_id"],
            "incidentId": ctx["inc_current_id"],
        },
    )
    assert war_room.status_code == 200, war_room.text
    war_id = war_room.json()["id"]

    # 4. Post message to war room
    m_res = client.post(
        f"/api/v1/collaboration/channels/{war_id}/messages",
        headers=ctx["l2_headers"],
        json={"body": "Tracking beacon telemetry on prod finance server."},
    )
    assert m_res.status_code == 200, m_res.text

    msgs = client.get(f"/api/v1/collaboration/channels/{war_id}/messages", headers=ctx["l1_headers"])
    assert msgs.status_code == 200
    assert any("Tracking beacon telemetry" in m["body"] for m in msgs.json()["messages"])

    # 5. Generate report as L2, then share in 1-click via /collaboration/share to L3 & War-Room
    rep_res = client.post(
        f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/request",
        headers=ctx["l2_headers"],
        json={"requiredLevel": "L2_ANALYST", "allowNow": True},
    )
    assert rep_res.status_code == 200
    rep_id = rep_res.json()["id"]

    share_res = client.post(
        "/api/v1/collaboration/share",
        headers=ctx["l2_headers"],
        json={
            "artifactType": "INVESTIGATION_REPORT",
            "artifactId": rep_id,
            "recipientUserIds": [ctx["l3_id"]],
            "channelIds": [war_id],
            "note": "Escalating inventory dossier for review.",
        },
    )
    assert share_res.status_code == 200, share_res.text
    s_data = share_res.json()
    assert s_data["shared"] is True
    assert len(s_data["channelIds"]) == 2

    # 6. L3 checks unread badge, reads channels, and verifies unread clears to 0
    unread = client.get("/api/v1/collaboration/unread", headers=ctx["l3_headers"])
    assert unread.status_code == 200
    assert unread.json()["totalUnread"] >= 1

    for cid in s_data["channelIds"]:
        r_mark = client.post(f"/api/v1/collaboration/channels/{cid}/read", headers=ctx["l3_headers"])
        assert r_mark.status_code == 200
        assert r_mark.json()["unreadCount"] == 0

    unread_after = client.get("/api/v1/collaboration/unread", headers=ctx["l3_headers"])
    assert unread_after.status_code == 200
    for cid in s_data["channelIds"]:
        assert cid not in unread_after.json()["byChannel"]


def test_stage6a_multi_tenant_isolation_and_audit_chain(monkeypatch):
    tag = uuid.uuid4().hex[:6].upper()
    ctx = _setup_stage6a_env(tag)
    _mock_syscollector_responses(monkeypatch)

    # Create & generate report in Org A + private DM in Org A
    rep = client.post(
        f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/request",
        headers=ctx["l2_headers"],
        json={"requiredLevel": "L2_ANALYST", "allowNow": True},
    ).json()
    rep_id = rep["id"]

    dm = client.post(
        "/api/v1/collaboration/channels",
        headers=ctx["l2_headers"],
        json={"channelType": "DIRECT", "recipientUserId": ctx["l3_id"]},
    ).json()
    dm_id = dm["id"]

    # Org B attempts cross-tenant report access / request / export -> 403
    assert client.get(f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports", headers=ctx["orgb_headers"]).status_code == 403
    assert client.get(f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/{rep_id}", headers=ctx["orgb_headers"]).status_code == 403
    assert client.get(f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/{rep_id}/export?format=json", headers=ctx["orgb_headers"]).status_code == 403

    # Org B attempts cross-tenant DM open with Org A user, read/post Org A DM, or share Org A report -> 403
    assert client.post(
        "/api/v1/collaboration/channels",
        headers=ctx["orgb_headers"],
        json={"channelType": "DIRECT", "recipientUserId": ctx["l2_id"]},
    ).status_code == 403
    assert client.get(f"/api/v1/collaboration/channels/{dm_id}/messages", headers=ctx["orgb_headers"]).status_code == 403
    assert client.post(
        f"/api/v1/collaboration/channels/{dm_id}/messages",
        headers=ctx["orgb_headers"],
        json={"body": "cross-tenant probe"},
    ).status_code == 403
    assert client.post(
        "/api/v1/collaboration/share",
        headers=ctx["orgb_headers"],
        json={"artifactType": "INVESTIGATION_REPORT", "artifactId": rep_id, "recipientUserIds": [ctx["orgb_id"]]},
    ).status_code == 403

    # Share legitimately within Org A, export PDF legitimately, and verify SHA-256 audit chain integrity
    share_ok = client.post(
        "/api/v1/collaboration/share",
        headers=ctx["l2_headers"],
        json={"artifactType": "INVESTIGATION_REPORT", "artifactId": rep_id, "recipientUserIds": [ctx["l3_id"]]},
    )
    assert share_ok.status_code == 200

    export_ok = client.get(
        f"/api/v1/investigations/{ctx['inv_id']}/inventory-reports/{rep_id}/export?format=pdf",
        headers=ctx["l2_headers"],
    )
    assert export_ok.status_code == 200

    audit_verify = client.get("/api/v1/audit/verify", headers=ctx["l3_headers"])
    assert audit_verify.status_code == 200, audit_verify.text
    assert audit_verify.json()["valid"] is True

    db = SessionLocal()
    try:
        actions = {
            row.action
            for row in db.query(AuditEntryModel).filter(AuditEntryModel.org_id == ctx["org_a"]).all()
        }
        assert "INVENTORY_REPORT_REQUESTED" in actions
        assert "INVENTORY_REPORT_ALLOWED" in actions
        assert "INVENTORY_REPORT_GENERATED" in actions
        assert "INVENTORY_REPORT_EXPORTED" in actions
        assert "INTERNAL_ARTIFACT_SHARED" in actions
    finally:
        db.close()
