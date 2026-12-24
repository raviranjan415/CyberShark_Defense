import datetime as dt
import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.config import settings
from backend.database.models import AlertModel, ForwarderReceiptModel
from backend.database.session import SessionLocal
from backend.engine.event_store import event_store, EventStore
from backend.engine.forwarder_delivery import scoped_id
from cybershark_forwarder.buffer import DiskBoundedQueue
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.config import ForwarderConfig
from cybershark_forwarder.collectors.file_tailer import FileTailerCollector
from cybershark_forwarder.collectors.linux_collector import LinuxSystemCollector

c = TestClient(app)
API = "/api/v1"


@pytest.fixture
def admin():
    r = c.post(API + "/auth/login", json={"identifier":"CSDSADMIN_1011","password":"@Lpucap1970"})
    assert r.status_code == 200
    return {"Authorization": "Bearer " + r.json()["token"]}


def enroll(admin, host):
    token = c.post(API + "/forwarders/generate-token", headers=admin).json()["enrollmentToken"]
    r = c.post(API + "/forwarders/enroll", json={"enrollmentToken":token,"hostname":host,
        "ipAddress":"10.9.0.20","osType":"Linux","version":"2.1.0","instanceId":uuid.uuid4().hex})
    assert r.status_code == 200, r.text
    return r.json()


def deliver(node, events, batch="manual"):
    return c.post(API + "/forwarders/" + node["forwarderId"] + "/events",
        headers={"Authorization":"Bearer " + node["secretToken"]},
        json={"deliveryProtocol":2,"batchId":batch,"events":events})


def test_independent_installs_and_retry_and_quarantine(admin):
    host = "SHARED-" + uuid.uuid4().hex[:8]
    a, b = enroll(admin, host), enroll(admin, host)
    assert a["forwarderId"] != b["forwarderId"]
    payload = [{"id":"same-record-1","rawLog":"auth event", "forwarderId":"forged", "orgId":"foreign"},
               {"id":"bad-2","unknown":1}]
    one = deliver(a,payload)
    assert one.status_code == 200, one.text
    assert [r["status"] for r in one.json()["receipts"]] == ["INDEXED","QUARANTINED"]
    two = deliver(b,payload[:1])
    assert two.status_code == 200, two.text
    key_a, key_b = one.json()["acceptedIds"][0], two.json()["acceptedIds"][0]
    assert key_a != key_b
    assert event_store.get_event_by_id(key_a)["forwarderId"] == a["forwarderId"]
    assert event_store.get_event_by_id(key_b)["forwarderId"] == b["forwarderId"]
    repeated = deliver(a,payload)
    assert repeated.json()["persisted"] == 0 and repeated.json()["quarantined"] == 0
    assert repeated.json()["receipts"] == one.json()["receipts"]
    with SessionLocal() as db:
        r = db.get(ForwarderReceiptModel, one.json()["receipts"][1]["eventId"])
        assert r.disposition == "QUARANTINED"
        assert json.loads(r.raw_payload)["unknown"] == 1
    dlq = c.get(API + "/forwarders/" + a["forwarderId"] + "/delivery-quarantine", headers=admin)
    assert dlq.status_code == 200 and dlq.json()[0]["sourceId"] == "bad-2"
    assert c.post(API + "/forwarders/" + a["forwarderId"] + "/revoke",headers=admin).status_code == 200
    assert deliver(a,payload).status_code == 403
    assert deliver(b,payload[:1]).status_code == 200


def test_partial_index_failure_retains_retry(admin, monkeypatch):
    from backend.infrastructure.opensearch import opensearch_service
    node = enroll(admin, "INDEX-" + uuid.uuid4().hex[:8])
    events = [{"id":i,"rawLog":i} for i in ("event-1","event-2")]
    monkeypatch.setattr(settings,"OPENSEARCH_ENABLED",True)
    calls = []
    def partial(docs):
        calls.append(docs)
        return 1,[{"index":{"_id":docs[1]["event_id"],"error":"simulated refusal"}}]
    monkeypatch.setattr(opensearch_service,"bulk_index_events",partial)
    r = deliver(node,events)
    assert r.status_code == 200, r.text
    assert [x["status"] for x in r.json()["receipts"]] == ["INDEXED","RETRY"]
    monkeypatch.setattr(opensearch_service,"bulk_index_events",lambda docs: (len(docs),[]))
    retry = deliver(node,events)
    assert [x["status"] for x in retry.json()["receipts"]] == ["INDEXED","INDEXED"]
    assert retry.json()["persisted"] == 1


def test_disk_failure_has_no_terminal_receipt(admin, monkeypatch):
    node = enroll(admin, "STORE-" + uuid.uuid4().hex[:8])
    events = [{"id":"disk-1","rawLog":"durability test"}]
    original = event_store.add_event
    def fail(_):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(event_store,"add_event",fail)
    failing = TestClient(app,raise_server_exceptions=False)
    r = failing.post(API + "/forwarders/" + node["forwarderId"] + "/events",
        headers={"Authorization":"Bearer " + node["secretToken"]},
        json={"deliveryProtocol":2,"events":events})
    assert r.status_code == 500
    key = scoped_id("ORG-CYBERSHARK",node["forwarderId"],"disk-1")
    with SessionLocal() as db:
        assert db.get(ForwarderReceiptModel,key) is None
    monkeypatch.setattr(event_store,"add_event",original)
    assert deliver(node,events).json()["persisted"] == 1


def test_file_spool_checkpoint_restart_backpressure_partial_line(tmp_path):
    source = tmp_path / "audit.log"
    source.write_bytes(b"one\ntwo\nunfinished")
    q = DiskBoundedQueue(str(tmp_path/"spool"), max_events=1)
    f = FileTailerCollector(str(source), queue=q)
    assert len(f.collect()) == 1
    assert f.collect() == []
    saved = q.get_batch()[0]["id"]
    q.close()
    q = DiskBoundedQueue(str(tmp_path/"spool"), max_events=1)
    f = FileTailerCollector(str(source),queue=q)
    assert q.get_batch()[0]["id"] == saved
    q.acknowledge_batch(1)
    assert f.collect()[0]["rawLog"] == "two"
    q.acknowledge_batch(1)
    assert f.collect() == []
    with source.open("ab") as out:
        out.write(b"-complete\n")
    assert f.collect()[0]["rawLog"] == "unfinished-complete"
    assert q.dropped_count == 0
    q.close()


def test_linux_new_file_and_journal_cursor(tmp_path,monkeypatch):
    from cybershark_forwarder.collectors import linux_collector
    source = tmp_path / "app.log"
    q = DiskBoundedQueue(str(tmp_path/"spool"),max_events=3)
    seen = []
    def native(cursor,limit):
        seen.append(cursor)
        return [] if cursor else [{"__CURSOR":"c1","__REALTIME_TIMESTAMP":1700000000000000,"PRIORITY":"3","MESSAGE":"journal message"}]
    monkeypatch.setattr(linux_collector,"read_journal",native)
    col = LinuxSystemCollector([str(source)],str(tmp_path/"cursor"),queue=q)
    source.write_text("new log\n")
    assert len(col.collect()) == 2
    q.close()
    q = DiskBoundedQueue(str(tmp_path/"spool"),max_events=3)
    col = LinuxSystemCollector([str(source)],str(tmp_path/"cursor"),queue=q)
    assert col.collect() == []
    assert seen == [None,"c1"]
    assert len(q.get_batch()) == 2
    q.close()


def test_client_refuses_unverified_ack(tmp_path,monkeypatch):
    client = ForwarderHTTPClient(ForwarderConfig(server_url="http://testserver",
        forwarder_id="a",secret_token="b",buffer_dir=str(tmp_path)))
    monkeypatch.setattr(client,"_apply_backoff",lambda:None)
    data = [{"id":"sample","rawLog":"test"}]
    client.client = httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,json={"status":"success","persisted":0})))
    assert not client.send_events(data)
    client.client.close()
    def reply(req):
        batch = json.loads(req.content)
        return httpx.Response(200,json={"deliveryProtocol":2,"batchId":batch["batchId"],
            "receipts":[{"sourceId":"sample","status":"INDEXED"}]})
    client.client = httpx.Client(transport=httpx.MockTransport(reply))
    assert client.send_events(data)
    client.close()


def test_filter_preview_activate_risk_override_and_disable(admin):
    key = uuid.uuid4().hex[:12]
    title, host = "Known scheduled test "+key, "FILTER-"+key
    rows = []
    for severity, risky in [("low",False),("low",True),("high",False)]:
        eid = uuid.uuid4().hex
        event_store.add_event({"id":eid,"orgId":"ORG-CYBERSHARK","rawLog":"test evidence",
            "severity":"high" if risky else "info"})
        aid = "ALT-"+uuid.uuid4().hex
        rows.append((aid,severity,risky))
        with SessionLocal() as db:
            db.add(AlertModel(id=aid,org_id="ORG-CYBERSHARK",title=title,source="TestSource",
                asset_hostname=host,severity=severity,category="Test",description="Test",
                timestamp=dt.datetime.now(dt.timezone.utc),evidence_ids=json.dumps([eid])))
            db.commit()
    form = {"source":"TestSource","title":title,"host":host,"severity":"low","reason":"Approved scheduled test","days":1}
    resp = c.post(API+"/ai/triage/filters/preview",headers=admin,json=form)
    assert resp.status_code == 200, resp.text
    assert resp.json()["matched"] == 1
    created = c.post(API+"/ai/triage/filters",headers=admin,json=form)
    assert created.status_code == 200, created.text
    policy = created.json()["id"]
    def members():
        q = c.get(API+"/ai/triage?limit=500",headers=admin).json()
        return {m["id"]:m for g in q["groups"] for m in g["members"]}
    m = members()
    assert m[rows[0][0]]["routingPolicy"] == policy
    assert not m[rows[1][0]]["routingPolicy"] and not m[rows[2][0]]["routingPolicy"]
    r = c.post(API+"/ai/triage/filters/"+policy+"/disable",headers=admin,json={"reason":"Test complete"})
    assert r.status_code == 200 and not r.json()["enabled"]
    assert not members()[rows[0][0]]["routingPolicy"]


def test_automatic_advisory_is_budgeted_and_non_mutating(monkeypatch):
    from backend.engine import auto_triage
    from backend.database.models import AutomatedTriageAdviceModel, TriageReviewModel
    tenant = "ORG-AUTO-" + uuid.uuid4().hex[:8]
    ids = []
    with SessionLocal() as db:
        for _ in range(2):
            a = AlertModel(id="ALT-"+uuid.uuid4().hex,org_id=tenant,title="Auto",
                category="Test",source="Test",severity="high",description="test",
                timestamp=dt.datetime.now(dt.timezone.utc))
            db.add(a); ids.append(a.id)
        db.commit()
    monkeypatch.setenv("TRIAGE_PROVIDER","off")
    assert auto_triage.run_one(tenant) is None
    monkeypatch.setenv("TRIAGE_PROVIDER","ollama")
    mocked = {"label":"UNCERTAIN","mode":"abstained","provider":"ollama",
              "models":[],"citations":[],"promptVersion":"test","verifiedEventIds":[],
              "missing":[],"uncertainty":"high","rationale":"test"}
    monkeypatch.setattr(auto_triage,"explain",lambda a,t: mocked)
    first = auto_triage.run_one(tenant)
    assert first in ids
    with SessionLocal() as db:
        assert db.query(AutomatedTriageAdviceModel).filter_by(org_id=tenant).count() == 1
        assert db.get(AlertModel,first).status == "OPEN"
        assert db.get(TriageReviewModel,(tenant,first)) is None
    second = auto_triage.run_one(tenant)
    assert second != first and second in ids
    assert auto_triage.run_one(tenant) is None
