"""Master QA remediation regression tests (Waves A-C + worker-restart dedup & audit hooks)."""

import datetime
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from backend.api.deps import ROLE_PERMISSIONS
from backend.database.models import AlertModel, SOARActionModel
from backend.database.session import SessionLocal
from backend.engine.detection_engine import detection_engine
from backend.main import app


client = TestClient(app)
API = "/api/v1"
PW = "MasterQa!2026-Strong"


def _login(uid: str, password: str = PW) -> dict:
    r = client.post(f"{API}/auth/login", json={"identifier": uid, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _hdr(session: dict) -> dict:
    return {"Authorization": f"Bearer {session['token']}"}


def _create_user(admin_hdr: dict, role: str) -> tuple[str, dict]:
    uid = f"QA_{role}_{uuid.uuid4().hex[:6]}".upper()
    res = client.post(
        f"{API}/users",
        headers=admin_hdr,
        json={"userId": uid, "name": uid, "email": f"{uid.lower()}@qa.local", "password": PW, "role": role},
    )
    assert res.status_code == 200, res.text
    sess = _login(uid)
    return res.json()["id"], sess


@pytest.fixture(scope="module")
def admin_headers():
    return _hdr(_login("CSDSADMIN_1011", "@Lpucap1970"))


def test_wave_a_delta_rollback_and_org_policy_lock(admin_headers):
    uid, sess = _create_user(admin_headers, "L2_ANALYST")
    h_u = _hdr(sess)
    base_perms = set(ROLE_PERMISSIONS["L2_ANALYST"])
    assert "THREAT_HUNTING" in base_perms

    # Org policy lock blocks granting a restricted permission unless org policy is updated
    lock_res = client.patch(
        f"{API}/organizations/current/policy",
        headers=admin_headers,
        json={"restrictedPermissions": ["MANAGE_USERS"]},
    )
    assert lock_res.status_code == 200, lock_res.text

    acc0 = client.get(f"{API}/users/{uid}/access", headers=admin_headers).json()
    denied_grant = client.put(
        f"{API}/users/{uid}/access",
        headers=admin_headers,
        json={"revision": acc0["revision"], "grant": ["MANAGE_USERS"], "deny": [], "reason": "Test org lock"},
    )
    assert denied_grant.status_code in (400, 403), denied_grant.text

    # Grant VIEW_AUDIT then revoke SEARCH as two separate operations; roll back ONLY VIEW_AUDIT
    r1 = client.put(
        f"{API}/users/{uid}/access",
        headers=admin_headers,
        json={"revision": acc0["revision"], "grant": ["VIEW_AUDIT"], "deny": [], "reason": "Temporary audit review"},
    )
    assert r1.status_code == 200, r1.text
    rev1 = r1.json()["revision"]

    r2 = client.put(
        f"{API}/users/{uid}/access",
        headers=admin_headers,
        json={"revision": rev1, "grant": ["VIEW_AUDIT"], "deny": ["SEARCH"], "reason": "Restrict search"},
    )
    assert r2.status_code == 200, r2.text

    desc_mid = r2.json()
    assert "VIEW_AUDIT" in desc_mid["effective"]
    assert "SEARCH" not in desc_mid["effective"]
    assert "THREAT_HUNTING" in desc_mid["effective"]

    target_entry = next(
        e for e in desc_mid["history"]
        if "VIEW_AUDIT" in (e.get("after", {}).get("grant") or []) and "VIEW_AUDIT" not in (e.get("before", {}).get("grant") or [])
    )

    rb = client.post(
        f"{API}/users/{uid}/access/{target_entry['id']}/rollback",
        headers=admin_headers,
        json={"revision": desc_mid["revision"], "permission": "VIEW_AUDIT", "reason": "Delta rollback check"},
    )
    assert rb.status_code == 200, rb.text
    after_perms = set(rb.json()["effective"])
    assert "VIEW_AUDIT" not in after_perms
    assert "THREAT_HUNTING" in after_perms  # Unrelated permission preserved!
    assert "SEARCH" not in after_perms       # Other delta preserved!

    # Reset back to clean role default
    rst = client.post(
        f"{API}/users/{uid}/access/reset",
        headers=admin_headers,
        json={"revision": rb.json()["revision"], "reason": "Reset back to role defaults"},
    )
    assert rst.status_code == 200, rst.text
    assert set(rst.json()["effective"]) == base_perms

    # Unlock org policy cleanly
    client.patch(f"{API}/organizations/current/policy", headers=admin_headers, json={"restrictedPermissions": []})

    # Verify user still logs in and sees search endpoint
    assert client.get(f"{API}/search/fields", headers=h_u).status_code == 200


def test_wave_a_audit_filter_export_and_hash_chain_hooks(admin_headers):
    inv_res = client.post(
        f"{API}/investigations",
        headers=admin_headers,
        json={"title": "Audit Hook Investigation"},
    )
    assert inv_res.status_code == 200
    inv_id = inv_res.json()["id"]

    upd_res = client.put(f"{API}/investigations/{inv_id}", headers=admin_headers, json={"priority": "CRITICAL"})
    assert upd_res.status_code == 200

    exp_pkg = client.post(f"{API}/investigations/{inv_id}/export-package", headers=admin_headers)
    assert exp_pkg.status_code == 200

    sav_res = client.post(
        f"{API}/search/saved",
        headers=admin_headers,
        json={"title": "QA Audit Saved", "query": "severity=\"high\"", "mode": "CSQL"},
    )
    assert sav_res.status_code == 200
    sav_id = sav_res.json()["id"]
    assert client.delete(f"{API}/search/saved/{sav_id}", headers=admin_headers).status_code == 200

    filtered = client.get(f"{API}/audit?action=INVESTIGATION_CREATED", headers=admin_headers)
    assert filtered.status_code == 200
    assert any(e["entityId"] == inv_id for e in filtered.json())

    exp_csv = client.get(f"{API}/audit/export?format=csv", headers=admin_headers)
    assert exp_csv.status_code == 200
    assert "text/csv" in exp_csv.headers["content-type"]

    verify = client.get(f"{API}/audit/verify", headers=admin_headers).json()
    assert verify["valid"] is True, verify


def test_wave_b_soar_modes_takeover_resume_and_honest_compensation(admin_headers):
    inc_res = client.post(
        f"{API}/incidents",
        headers=admin_headers,
        json={
            "title": "SOAR Takeover Incident",
            "severity": "high",
            "summary": "QA SOAR orchestration test",
            "affectedAssetNames": ["QA-HOST-01"],
        },
    )
    assert inc_res.status_code == 200
    inc_id = inc_res.json()["id"]

    # 1) AUTO_EXECUTE with mid-flight step takeover -> pause -> resume remaining without duplicating step 0/1
    run_res = client.post(
        f"{API}/soar/runs",
        headers=admin_headers,
        json={"incidentId": inc_id, "targetEntity": "QA-HOST-01", "mode": "AUTO_EXECUTE", "simulateInFlightStep": 2},
    )
    assert run_res.status_code == 200, run_res.text
    run = run_res.json()
    run_id = run["id"]
    assert run["ownerType"] == "AUTOMATION"
    assert run["activeStepInFlight"] == 2
    first_step_done_at = run["steps"][0]["completedAt"]
    assert first_step_done_at is not None

    take_res = client.post(f"{API}/soar/runs/{run_id}/takeover", headers=admin_headers, json={"reason": "Analyst intervention"})
    assert take_res.status_code == 200
    assert take_res.json()["ownerType"] == "HUMAN"
    inv_manual = client.post(f"{API}/soar/runs/{run_id}/investigate-manually", headers=admin_headers, json={"reason": "Inspecting host"})
    assert inv_manual.status_code == 200

    resumed = client.post(f"{API}/soar/runs/{run_id}/resume", headers=admin_headers, json={"reason": "Safe to finish"})
    assert resumed.status_code == 200
    assert resumed.json()["status"] in ("COMPLETED", "VERIFIED")
    # Step 0 must NOT be re-executed on resume
    assert resumed.json()["steps"][0]["completedAt"] == first_step_done_at

    # 2) AI_ASSISTED mode ask-ai + accept/skip + honest irreversible compensation report
    ai_run = client.post(
        f"{API}/soar/runs",
        headers=admin_headers,
        json={"incidentId": inc_id, "targetEntity": "QA-HOST-01", "mode": "AI_ASSISTED"},
    ).json()
    ai_run_id = ai_run["id"]
    asked = client.post(f"{API}/soar/runs/{ai_run_id}/ask-ai", headers=admin_headers).json()
    assert asked["aiSuggestions"]["0"]["available"] is True
    assert client.post(f"{API}/soar/runs/{ai_run_id}/steps/0/ai-decision", headers=admin_headers, json={"decision": "accept"}).status_code == 200
    assert client.post(f"{API}/soar/runs/{ai_run_id}/steps/1/skip", headers=admin_headers, json={"reason": "Not needed"}).status_code == 200

    # Test irreversible action compensation honesty directly
    db = SessionLocal()
    try:
        irr_id = f"SOAR-IRR-{uuid.uuid4().hex[:6].upper()}"
        act = SOARActionModel(
            id=irr_id,
            org_id="ORG-CYBERSHARK",
            incident_id=inc_id,
            action_type="KILL_PROCESS",
            target_entity="powershell.exe",
            target_type="PROCESS",
            approval_status="EXECUTED",
            approved_by="QA_ADMIN",
            executed_at=datetime.datetime.now(datetime.timezone.utc),
        )
        db.add(act)
        db.commit()
    finally:
        db.close()

    rb_act = client.post(f"{API}/soar/actions/{irr_id}/rollback", headers=admin_headers, json={"reason": "Attempt undo"})
    assert rb_act.status_code == 200, rb_act.text
    rb_data = rb_act.json()
    assert rb_data.get("reversed") is False
    assert rb_data.get("compensationStatus") == "IRREVERSIBLE_NOT_REVERSED"


def test_wave_c_mitre_owasp_compliance_ai_and_rule_versioning(admin_headers):
    # B17 MITRE + OWASP Provenance & PDF/CSV Export
    matrix = client.get(f"{API}/mitre/live-matrix", headers=admin_headers)
    assert matrix.status_code == 200
    mdata = matrix.json()
    assert mdata["provenance"]["releaseVersion"]
    assert "activelyMappedTechniques" in mdata["coverage"]
    assert "unclassifiedFindings" in mdata["coverage"]

    owasp = client.get(f"{API}/mitre/owasp", headers=admin_headers).json()
    assert len(owasp["owaspWeb"]) == 10
    assert len(owasp["owaspLlm"]) == 10

    assert client.get(f"{API}/mitre/frameworks/export?format=csv", headers=admin_headers).status_code == 200
    pdf_fw = client.get(f"{API}/mitre/frameworks/export?format=pdf", headers=admin_headers)
    assert pdf_fw.status_code == 200 and pdf_fw.content.startswith(b"%PDF")

    # B18 Multi-Jurisdiction Compliance Center + Array topControls
    comp_rep = client.get(f"{API}/reports/compliance", headers=admin_headers)
    assert comp_rep.status_code == 200
    comp_frameworks = comp_rep.json()["frameworks"]
    assert isinstance(comp_frameworks, dict) and comp_frameworks
    assert all(isinstance(fw["topControls"], list) for fw in comp_frameworks.values())

    for jur, expected in (("INDIA", "INDIA"), ("EUROPE", "EUROPE"), ("UNITED_STATES", "UNITED_STATES"), ("EU", "EUROPE"), ("US", "UNITED_STATES")):
        cc = client.get(f"{API}/reports/compliance-center?jurisdiction={jur}", headers=admin_headers)
        assert cc.status_code == 200
        cdata = cc.json()
        assert cdata["jurisdiction"] == expected
        assert any(fw["applicability"] == "APPLICABLE" for fw in cdata["frameworks"])
        assert all(d.get("autoSubmitted") is False for d in cdata["incidentReportingDrafts"])

    cc_pdf = client.get(f"{API}/reports/compliance-center/export?format=pdf&jurisdiction=INDIA", headers=admin_headers)
    assert cc_pdf.status_code == 200 and cc_pdf.content.startswith(b"%PDF")

    # B19 AI abstentionRate, versioned datasets, compare & promotion/rollback
    for idx, (gt, pred, cat) in enumerate([
        ("malicious", "malicious", "TRUE_POSITIVE"),
        ("benign", "benign", "TRUE_NEGATIVE"),
        ("malicious", "abstain", "INSUFFICIENT_EVIDENCE"),
    ]):
        s_res = client.post(
            f"{API}/ai/evaluation/samples",
            headers=admin_headers,
            json={
                "datasetSplit": "holdout",
                "groundTruthLabel": gt,
                "predictedLabel": pred,
                "evaluationCategory": cat,
                "modelVersion": "3.1.0-rc1",
                "eventId": f"QA-EV-{idx}-{uuid.uuid4().hex[:5]}",
            },
        )
        assert s_res.status_code == 201, s_res.text

    perf = client.get(f"{API}/ai/performance?datasetSplit=holdout", headers=admin_headers).json()
    assert "abstentionRate" in perf
    assert perf["abstentionRate"] > 0

    ds = client.post(
        f"{API}/ai/evaluation/datasets",
        headers=admin_headers,
        json={"name": "Holdout v3", "version": f"3.1.{uuid.uuid4().hex[:3]}", "datasetSplit": "holdout"},
    )
    assert ds.status_code == 201
    cmp_res = client.post(
        f"{API}/ai/evaluation/compare",
        headers=admin_headers,
        json={"candidateVersion": "3.1.0-rc1", "baselineVersion": "2.0.0", "datasetId": ds.json()["id"]},
    )
    assert cmp_res.status_code == 200
    promo_id = cmp_res.json()["id"]
    app_res = client.post(f"{API}/ai/models/{promo_id}/approve", headers=admin_headers, json={"note": "QA approval"})
    assert app_res.status_code == 200, app_res.text
    assert app_res.json()["status"] == "APPROVED_PROMOTED"
    rb_m = client.post(f"{API}/ai/models/{promo_id}/rollback", headers=admin_headers, json={"note": "Rollback drill"})
    assert rb_m.status_code == 200
    assert rb_m.json()["status"] == "ROLLED_BACK"

    # B08 Detection rule patch version bump & mandatory backtest gate before apply
    rule_res = client.post(
        f"{API}/detection-engine/rules",
        headers=admin_headers,
        json={
            "name": "QA Versioned Rule",
            "description": "QA test detection rule versioning",
            "ruleType": "CSQL",
            "logic": 'search severity="critical"',
            "severity": "high",
        },
    )
    assert rule_res.status_code == 200, rule_res.text
    rid = rule_res.json()["id"]
    assert rule_res.json()["version"] == "1.0.0"

    upd_r = client.put(f"{API}/detection-engine/rules/{rid}", headers=admin_headers, json={"severity": "critical"})
    assert upd_r.status_code == 200
    assert upd_r.json()["version"] == "1.0.1"

    fb_res = client.post(
        f"{API}/detections/feedback",
        headers=admin_headers,
        json={"ruleId": rid, "feedbackType": "FALSE_POSITIVE", "comment": "Too noisy on admin host"},
    )
    assert fb_res.status_code == 200, fb_res.text
    props = client.get(f"{API}/detection-engine/proposals", headers=admin_headers).json()
    prop = next((p for p in props if p.get("ruleId") == rid), None)
    assert prop is not None
    pid = prop["id"]
    assert client.post(f"{API}/detection-engine/proposals/{pid}/apply", headers=admin_headers).status_code == 400
    bt_res = client.post(f"{API}/detection-engine/proposals/{pid}/backtest", headers=admin_headers)
    assert bt_res.status_code == 200
    ap_res = client.post(f"{API}/detection-engine/proposals/{pid}/apply", headers=admin_headers)
    assert ap_res.status_code == 200
    rb_res = client.post(f"{API}/detection-engine/proposals/{pid}/rollback", headers=admin_headers)
    assert rb_res.status_code == 200


def test_b08_detection_worker_restart_dedup():
    ev_id = f"EVT-RESTART-{uuid.uuid4().hex[:8]}"
    evt = {
        "id": ev_id,
        "orgId": "ORG-CYBERSHARK",
        "eventType": "Process Creation",
        "source": "EDR",
        "host": "WORKSTATION-QA-99",
        "user": "tester",
        "sourceIp": "10.9.9.9",
        "rawLog": "powershell.exe -enc aWV4IChOZXctT2JqZWN0IE5ldC5XZWJDbGllbnQp",
    }
    db = SessionLocal()
    before = db.query(AlertModel).filter(AlertModel.asset_hostname == "WORKSTATION-QA-99").count()
    db.close()

    detection_engine.process_event(evt)
    # Simulate worker process restart clearing in-memory _dedup_cache and replaying the exact same event
    detection_engine._dedup_cache.clear()
    detection_engine.process_event(evt)

    db = SessionLocal()
    after = db.query(AlertModel).filter(AlertModel.asset_hostname == "WORKSTATION-QA-99").count()
    db.close()
    assert after == before + 1
