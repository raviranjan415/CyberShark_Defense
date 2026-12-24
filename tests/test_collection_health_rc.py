import datetime as dt
import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from backend.config import settings
from backend.database.models import AlertModel, AuditEntryModel
from backend.database.models import PendingDetectionModel as Job
from backend.database.session import SessionLocal
from backend.engine.detection_delivery import MAX_ATTEMPTS, detection_engine, drain
from backend.engine.source_monitor import sweep
from backend.main import app
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.config import ForwarderConfig

c = TestClient(app)
api = "/api/v1"
fw = api + "/forwarders"
coverage = api + "/collection-health"


def login(name="CSDSADMIN_1011", password="@Lpucap1970"):
    res = c.post(api + "/auth/login", json=dict(identifier=name, password=password))
    assert res.status_code == 200
    return {"Authorization": "Bearer " + res.json()["token"]}


@pytest.fixture
def admin():
    return login()


def enroll(token):
    return c.post(
        fw + "/enroll",
        json=dict(
            enrollmentToken=token,
            hostname="QA-" + uuid.uuid4().hex[:8],
            instanceId=uuid.uuid4().hex,
            ipAddress="10.9.0.2",
            osType="Windows",
            version="2.2.0",
        ),
    )


@pytest.fixture
def node(admin):
    token = c.post(fw + "/generate-token", headers=admin).json()["enrollmentToken"]
    return enroll(token).json()


def send(node, event):
    return c.post(
        fw + "/" + node["forwarderId"] + "/events",
        headers={"Authorization": "Bearer " + node["secretToken"]},
        json={"batchId": "qa", "deliveryProtocol": 2, "events": [event]},
    )


def status(admin, node):
    return next(
        d
        for d in c.get(coverage, headers=admin).json()["devices"]
        if d["id"] == node["forwarderId"]
    )


def monitor(admin, node, minutes=1, source="Windows/Security"):
    return c.put(
        coverage + "/" + node["forwarderId"] + "/expectation",
        headers=admin,
        json={"minutes": minutes, "source": source, "reason": "QA coverage test"},
    )


def test_missing_source_snapshot_and_recovery(admin, node):
    assert monitor(admin, node).json()["state"] == "WAITING"
    now = dt.datetime.now(dt.timezone.utc)
    with SessionLocal() as db:
        sweep(db, now + dt.timedelta(minutes=2))
        sweep(db, now + dt.timedelta(minutes=3))
        gaps = (
            db.query(AlertModel)
            .filter(
                AlertModel.description.contains(node["forwarderId"]),
                AlertModel.id.startswith("GAP-"),
            )
            .all()
        )
        assert len(gaps) == 1 and gaps[0].status == "OPEN"
        gap = gaps[0].id
    assert send(
        node,
        dict(
            id="snapshot",
            source="HostSnapshot/Telemetry",
            telemetryKind="snapshot",
            rawLog="snapshot",
        ),
    ).is_success
    assert any(s["state"] == "SNAPSHOT" for s in status(admin, node)["sources"])
    with SessionLocal() as db:
        assert db.get(AlertModel, gap).status == "OPEN"
    old = dict(
        id="old",
        source="Windows/Security",
        rawLog="archived log",
        timestamp=(now - dt.timedelta(days=1)).isoformat(),
    )
    assert send(node, old).is_success
    assert status(admin, node)["logState"] == "GAP"
    current = dict(old, id="new", timestamp=now.isoformat())
    assert send(node, current).is_success
    assert send(node, current).json()["persisted"] == 0
    d = status(admin, node)
    assert d["logState"] == "MONITORED"
    assert (
        next(s for s in d["sources"] if s["source"] == "Windows/Security")["received"]
        == 2
    )
    assert monitor(admin, node, 0).json()["state"] == "OBSERVED"
    with SessionLocal() as db:
        assert db.get(AlertModel, gap).status == "RESOLVED"
        assert (
            db.query(AuditEntryModel)
            .filter_by(action="SOURCE_MONITOR_CHANGED", entity_id=node["forwarderId"])
            .count()
            == 2
        )


def test_manual_investigation_preserved_and_tenant_scoped(admin, node):
    other = {**admin, "X-Tenant-ID": "OTHER-QA"}
    assert monitor(other, node).status_code == 404
    assert monitor(admin, node, 1, "HostSnapshot/Telemetry").status_code == 422
    assert monitor(admin, node).is_success
    assert not c.get(coverage, headers=other).json()["devices"]
    with SessionLocal() as db:
        sweep(db, dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=2))
        alert = (
            db.query(AlertModel)
            .filter(
                AlertModel.description.contains(node["forwarderId"]),
                AlertModel.id.startswith("GAP-"),
            )
            .one()
        )
        gap = alert.id
        alert.status = "INVESTIGATING"
        db.commit()
    assert monitor(admin, node, 0).is_success
    with SessionLocal() as db:
        assert db.get(AlertModel, gap).status == "INVESTIGATING"


def test_l1_cannot_manage_monitors(admin, node):
    name = "QARC" + uuid.uuid4().hex[:7]
    pw = "LabTestOnly!8623"
    res = c.post(
        api + "/users",
        headers=admin,
        json=dict(
            userId=name,
            password=pw,
            name="QA analyst",
            email=name + "@example.org",
            role="L1_ANALYST",
        ),
    )
    assert res.is_success, res.text
    analyst = login(name, pw)
    assert c.get(coverage, headers=analyst).status_code == 403
    assert monitor(analyst, node).status_code == 403
    assert (
        c.post(
            coverage + "/" + node["forwarderId"] + "/retry",
            headers=analyst,
            json={"reason": "test"},
        ).status_code
        == 403
    )


def test_recovery_after_partial_evaluation(admin, node, monkeypatch):
    real = detection_engine.process_event

    def fail_after_alert(doc):
        real(doc)
        raise RuntimeError("simulated crash after alert commit")

    event = dict(
        id="gw-01",
        source="AI gateway",
        eventType="unauthorized_tool_call",
        category="ai_security",
        rawLog="Gateway policy denied tool invocation",
        severity="high",
    )
    with monkeypatch.context() as m:
        m.setattr(detection_engine, "process_event", fail_after_alert)
        result = send(node, event)
        eid = result.json()["acceptedIds"][0]
        assert status(admin, node)["pending"] == 1
        for _ in range(MAX_ATTEMPTS - 1):
            with SessionLocal() as db:
                db.get(Job, eid).due_at = dt.datetime.now(
                    dt.timezone.utc
                ) - dt.timedelta(seconds=1)
                db.commit()
            drain([eid])
    assert status(admin, node)["blocked"] == 1
    assert send(node, dict(event, rawLog="changed")).status_code == 409
    assert send(node, event).json()["persisted"] == 0
    assert (
        c.post(
            coverage + "/" + node["forwarderId"] + "/retry",
            headers=admin,
            json={"reason": "Rule store restored"},
        ).json()["requeued"]
        == 1
    )
    drain([eid])
    with SessionLocal() as db:
        assert db.get(Job, eid) is None
        assert (
            db.query(AlertModel).filter(AlertModel.evidence_ids.contains(eid)).count()
            == 1
        )


def test_one_time_token_and_default_restriction(admin, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_LEGACY_ENROLLMENT", False)
    assert enroll(settings.ENROLLMENT_TOKEN).status_code == 403
    token = c.post(fw + "/generate-token", headers=admin).json()["enrollmentToken"]
    with ThreadPoolExecutor(4) as pool:
        codes = sorted(r.status_code for r in pool.map(enroll, [token] * 4))
    assert codes == [200, 403, 403, 403]


def test_device_secret_never_reused_on_changed_server(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            dict(
                server_url="https://old.example",
                forwarder_id="f1",
                secret_token="fixture",
            )
        )
    )
    client = ForwarderHTTPClient(
        ForwarderConfig(
            server_url="https://new.example", state_file=str(path), enrollment_token=""
        )
    )
    try:
        assert not client.enroll()
        assert client.credential_state == "AUTH_FAILED"
        assert not client.config.secret_token
    finally:
        client.close()


def test_pause_resume_rotation_and_audited_revoke(admin, node):
    path = fw + "/" + node["forwarderId"]
    event = dict(id="one", source="Linux/Syslog", rawLog="service ready")
    assert send(node, event).is_success
    assert monitor(admin, node, 30, event["source"]).json()["state"] == "HEALTHY"
    assert c.post(path + "/suspend", headers=admin).is_success
    assert status(admin, node)["logState"] == "PAUSED"
    assert (
        c.get(
            path + "/self-status",
            headers={"Authorization": "Bearer " + node["secretToken"]},
        ).status_code
        == 403
    )
    assert send(node, event).status_code == 403
    assert c.post(path + "/rotate-token", headers=admin).status_code == 409
    assert c.post(path + "/unsuspend", headers=admin).is_success
    new = c.post(path + "/rotate-token", headers=admin).json()
    assert send(node, event).status_code == 401
    assert send(new, dict(event, id="two")).is_success
    assert c.delete(path, headers=admin).status_code == 409
    assert c.post(path + "/revoke", headers=admin).is_success
    assert send(new, event).status_code == 403
    with SessionLocal() as db:
        rows = (
            db.query(AuditEntryModel)
            .filter_by(entity_id=node["forwarderId"])
            .order_by(AuditEntryModel.chain_seq)
            .all()
        )
        assert all(
            r.chain_seq and json.loads(r.metadata_json)["_chain_v1"] for r in rows
        )
        assert [r.action for r in rows] == [
            "FORWARDER_ENROLLED",
            "SOURCE_MONITOR_CHANGED",
            "FORWARDER_SUSPENDED",
            "FORWARDER_RESUMED",
            "FORWARDER_SECRET_ROTATED",
            "FORWARDER_REVOKED",
        ]


@pytest.mark.parametrize("router", ["agents", "forwarders"])
def test_global_connector_controls_scoped_by_tenant(admin, router):
    other = {**admin, "X-Tenant-ID": "OTHER-QA"}
    path = api + "/" + router
    assert c.get(path + "/groups", headers=other).status_code == 403
    assert c.post(path + "/015/restart", headers=other).status_code == 403
    assert c.put(path + "/015/group/qa", headers=other).status_code == 403
    assert c.delete(path + "/015/group/qa", headers=other).status_code == 403
    assert c.delete(path + "/015", headers=other).status_code == 403


def test_installer_origin_and_expiry_are_checked(admin):
    for fields in (
        {"expiresInHours": 0},
        {"serverUrl": "https://invalid.example:70000"},
        {"installerBaseUrl": "https://invalid.example/?key=value"},
    ):
        assert (
            c.post(fw + "/generate-token", headers=admin, json=fields).status_code
            == 422
        )
