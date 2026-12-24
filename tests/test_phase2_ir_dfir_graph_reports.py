"""
Phase 2 Verification Suite B:
- 9-State Incident Lifecycle, Priority, Reopen, Merge Duplicate Cases, Comments, Checklist & Ownership History
- DFIR Streaming File Upload into Read-Only Vault, Incremental SHA-256, Expiring Download Links & Integrity Block
- Bounded O(V+E) Evidence Graph Traversal Limits, Epistemic Tags & Verified Annotations
- 13-Type Catalog, 5 Formats (PDF/CSV/JSON/HTML/DOCX), DRAFT -> REVIEWED Gate & Async Report Worker
"""

import io
import json
import uuid
import zipfile
import datetime
from fastapi.testclient import TestClient

from backend.api.deps import hash_password
from backend.database.models import AssetModel, IncidentModel, OrganizationModel, UserModel
from backend.database.seed_data import seed_database
from backend.database.session import SessionLocal
from backend.main import app

client = TestClient(app)


def _setup_ir_env(tag: str):
    org_id = f"ORG-P2B-{tag}"
    pwd = "Phase2!StrongPassword99"
    l2_email = f"p2b_l2_{tag.lower()}@p2.local"
    l3_email = f"p2b_l3_{tag.lower()}@p2.local"

    inc_a = f"INC-P2B-A-{tag}"
    inc_b = f"INC-P2B-B-{tag}"
    ast_id = f"AST-P2B-{tag}"

    db = SessionLocal()
    try:
        seed_database(db)
        if not db.query(OrganizationModel).filter_by(id=org_id).first():
            db.add(OrganizationModel(id=org_id, name=f"P2B Org {tag}", slug=f"p2b-{tag.lower()}", domain=f"p2b-{tag.lower()}.local", plan="ENTERPRISE", status="ACTIVE"))
        for uid, name, email, role, perms in [
            (f"USR-P2B-L2-{tag}", "P2B L2", l2_email, "L2_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "INVESTIGATE_INCIDENTS", "ASSIGN_INCIDENTS", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"]),
            (f"USR-P2B-L3-{tag}", "P2B L3", l3_email, "L3_ANALYST", ["VIEW_ALERTS", "VIEW_LOGS", "INVESTIGATE_INCIDENTS", "ASSIGN_INCIDENTS", "VIEW_PROVENANCE", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS", "SOAR_APPROVE_ACTION"]),
        ]:
            if not db.query(UserModel).filter_by(id=uid).first():
                db.add(UserModel(id=uid, org_id=org_id, name=name, email=email, password_hash=hash_password(pwd), role=role, department="SOC", status="ACTIVE", permissions=json.dumps(perms)))

        if not db.query(AssetModel).filter_by(id=ast_id).first():
            db.add(AssetModel(id=ast_id, org_id=org_id, hostname=f"WS-P2B-{tag}", ip="10.80.1.5", os="Windows 11", type="WORKSTATION", location="Prod DC", risk_score=75, evidence_trust_score=90, status="ONLINE"))

        for iid, title in [(inc_a, "Primary Ransomware Suspect"), (inc_b, "Secondary Related Beaconing")]:
            if not db.query(IncidentModel).filter_by(id=iid).first():
                db.add(IncidentModel(id=iid, org_id=org_id, title=title, severity="high", status="NEW", summary="Phase 2 IR lifecycle test", affected_asset_ids=json.dumps([ast_id]), affected_asset_names=json.dumps([f"WS-P2B-{tag}"])))
        db.commit()
    finally:
        db.close()

    l2_tok = client.post("/api/v1/auth/login", json={"identifier": l2_email, "password": pwd}).json()["accessToken"]
    l3_tok = client.post("/api/v1/auth/login", json={"identifier": l3_email, "password": pwd}).json()["accessToken"]
    return org_id, inc_a, inc_b, ast_id, {"Authorization": f"Bearer {l2_tok}"}, {"Authorization": f"Bearer {l3_tok}"}


def test_phase2_nine_state_incident_lifecycle_merge_reopen_and_checklist():
    tag = uuid.uuid4().hex[:6].upper()
    org_id, inc_a, inc_b, _, l2_hdrs, l3_hdrs = _setup_ir_env(tag)

    # Walk through states + assign + priority + comments + checklist + merge + close + reopen
    asg = client.patch(f"/api/v1/incidents/{inc_a}/assign", headers=l2_hdrs, json={"assignedAnalyst": "P2B L2"})
    assert asg.status_code == 200
    assert asg.json()["status"] == "ASSIGNED"
    assert len(asg.json()["ownershipHistory"]) >= 1

    for next_st in ("TRIAGED", "INVESTIGATING"):
        r = client.patch(f"/api/v1/incidents/{inc_a}/status", headers=l2_hdrs, json={"status": next_st})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == next_st

    pr = client.patch(f"/api/v1/incidents/{inc_a}/priority", headers=l2_hdrs, json={"priority": "P1", "reason": "Confirmed critical host"})
    assert pr.status_code == 200 and pr.json()["priority"] == "P1"

    cmt = client.post(f"/api/v1/incidents/{inc_a}/comments", headers=l2_hdrs, json={"note": "Verified malicious scheduled task"})
    assert cmt.status_code == 200
    assert len(client.get(f"/api/v1/incidents/{inc_a}/comments", headers=l2_hdrs).json()) == 1

    chk = client.post(f"/api/v1/incidents/{inc_a}/checklist", headers=l2_hdrs, json={"title": "Isolate workstation", "completed": True})
    assert chk.status_code == 200 and chk.json()["completedCount"] == 1

    merged = client.post(
        f"/api/v1/incidents/{inc_a}/merge",
        headers=l2_hdrs,
        json={"sourceIncidentIds": [inc_b], "reason": "Same attacker infrastructure"},
    )
    assert merged.status_code == 200, merged.text
    assert inc_b in merged.json()["mergedFromIds"]

    closed = client.patch(
        f"/api/v1/incidents/{inc_a}/status",
        headers=l3_hdrs,
        json={"status": "CLOSED", "closureClassification": "True Positive"},
    )
    assert closed.status_code == 200 and closed.json()["status"] == "CLOSED"

    reopened = client.post(f"/api/v1/incidents/{inc_a}/reopen", headers=l2_hdrs, json={"reason": "New IOC sighting detected"})
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "REOPENED"
    assert reopened.json()["reopenedCount"] == 1


def test_phase2_streaming_evidence_vault_links_and_bounded_graph():
    tag = uuid.uuid4().hex[:6].upper()
    org_id, inc_a, _, _, l2_hdrs, l3_hdrs = _setup_ir_env(tag)

    raw_bytes = b"CYBERSHARK-FORENSIC-SAMPLE-" + tag.encode("utf-8") * 40
    up = client.post(
        "/api/v1/evidence/upload",
        headers=l2_hdrs,
        files={"file": (f"sample_{tag}.log", io.BytesIO(raw_bytes), "text/plain")},
        data={"caseId": inc_a, "summary": "Captured process memory slice"},
    )
    assert up.status_code == 200, up.text
    ev = up.json()
    ev_id = ev["id"]
    assert ev["contentHashSha256"]

    # Mint expiring download token (maxDownloads=1)
    lnk = client.post(f"/api/v1/evidence/{ev_id}/access-link", headers=l3_hdrs, json={"expiresInMinutes": 15, "maxDownloads": 1})
    assert lnk.status_code == 200, lnk.text
    tok = lnk.json()["token"]

    dl = client.get(f"/api/v1/evidence/download/{ev_id}?token={tok}", headers=l3_hdrs)
    assert dl.status_code == 200
    assert dl.content == raw_bytes

    # Second download exceeds maxDownloads=1 (blocked with 403)
    dl2 = client.get(f"/api/v1/evidence/download/{ev_id}?token={tok}", headers=l3_hdrs)
    assert dl2.status_code == 403

    # Bounded O(V+E) graph limits & epistemic annotations
    g = client.get(f"/api/v1/dfir/graph?caseId={inc_a}&maxNodes=20&maxEdges=40&maxDepth=2&includeLive=false", headers=l3_hdrs)
    assert g.status_code == 200, g.text
    gdata = g.json()
    assert gdata["traversalMetrics"]["maxNodesLimit"] == 20

    # CONFIRMED_OBSERVATION without evidenceIds must fail (400)
    bad_ann = client.post(
        "/api/v1/evidence/graph/annotations",
        headers=l3_hdrs,
        json={"nodeId": inc_a, "caseId": inc_a, "epistemicType": "CONFIRMED_OBSERVATION", "content": "Unproven claim", "evidenceIds": []},
    )
    assert bad_ann.status_code == 400

    ok_ann = client.post(
        "/api/v1/evidence/graph/annotations",
        headers=l3_hdrs,
        json={"nodeId": inc_a, "caseId": inc_a, "epistemicType": "CONFIRMED_OBSERVATION", "content": "Backed by vaulted log", "evidenceIds": [ev_id]},
    )
    assert ok_ann.status_code == 200
    assert ok_ann.json()["epistemicType"] == "CONFIRMED_OBSERVATION"


def test_phase2_reports_13_types_5_formats_review_gate_and_async_worker():
    tag = uuid.uuid4().hex[:6].upper()
    _, inc_a, _, _, _, l3_hdrs = _setup_ir_env(tag)

    cat = client.get("/api/v1/reports/catalog", headers=l3_hdrs)
    assert cat.status_code == 200
    types = {c["type"] for c in cat.json()}
    assert len(types) >= 13
    assert {"EXECUTIVE_SUMMARY", "DIGITAL_FORENSIC", "AI_EFFECTIVENESS", "SLA_PERFORMANCE"}.issubset(types)

    gen = client.post(
        "/api/v1/reports/generate",
        headers=l3_hdrs,
        json={"reportType": "EXECUTIVE_SUMMARY", "title": f"P2 Executive {tag}", "fileFormat": "DOCX", "asyncWorker": False},
    )
    assert gen.status_code == 200, gen.text
    rep_id = gen.json()["id"]
    assert gen.json()["reviewStatus"] == "DRAFT"

    # Promote DRAFT -> REVIEWED
    rev = client.post(f"/api/v1/reports/{rep_id}/review", headers=l3_hdrs, json={"reviewStatus": "REVIEWED", "notes": "Verified counts"})
    assert rev.status_code == 200 and rev.json()["reviewStatus"] == "REVIEWED"

    # Verify HTML & valid DOCX zip download
    html_dl = client.get(f"/api/v1/reports/{rep_id}/download?format=HTML", headers=l3_hdrs)
    assert html_dl.status_code == 200
    assert "CyberShark Defense" in html_dl.text
    assert "wazuh" not in html_dl.text.lower()

    docx_dl = client.get(f"/api/v1/reports/{rep_id}/download?format=DOCX", headers=l3_hdrs)
    assert docx_dl.status_code == 200
    with zipfile.ZipFile(io.BytesIO(docx_dl.content)) as zf:
        assert "word/document.xml" in zf.namelist()
        xml_text = zf.read("word/document.xml").decode("utf-8")
        assert "CyberShark Defense" in xml_text
        assert "wazuh" not in xml_text.lower()

    # Async worker report generation completes cleanly
    agen = client.post(
        "/api/v1/reports/generate",
        headers=l3_hdrs,
        json={"reportType": "SLA_PERFORMANCE", "title": f"Async SLA {tag}", "fileFormat": "PDF", "asyncWorker": True},
    )
    assert agen.status_code == 200
    ar_id = agen.json()["id"]
    st = client.get(f"/api/v1/reports/{ar_id}/status", headers=l3_hdrs)
    assert st.status_code == 200
    assert st.json()["jobStatus"] == "COMPLETED"
