import datetime
import json
import uuid
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.api.deps import create_access_token
from backend.config import settings
from backend.database.models import AuditEntryModel, IncidentModel, UserModel
from backend.database.session import SessionLocal
from backend.engine.csql_engine import compile_to_opensearch_dsl, csql_engine
from backend.engine.event_store import event_store
from backend.engine.nl_search import nl_search_engine
from backend.infrastructure.index_manager import UNIFIED_SEARCH_INDEX_PATTERN
from backend.infrastructure.opensearch import opensearch_service
from backend.main import app

client = TestClient(app)


def _token_for_user_id(user_id: str) -> str:
    db = SessionLocal()
    try:
        user = db.query(UserModel).filter(UserModel.id == user_id).first()
        assert user is not None, f"Seed user {user_id} missing"
        return create_access_token({"sub": user.id, "role": user.role, "org_id": user.org_id})
    finally:
        db.close()


def _sample_unified_docs(now_iso: str):
    """Realistic raw engine alert + CyberShark uploaded telemetry fixtures (strictly test-only)."""
    engine_alert = {
        "@timestamp": now_iso,
        "id": "ENG-ALT-3A01",
        "event_id": "ENG-ALT-3A01",
        "org_id": "ORG-CYBERSHARK",
        "agent": {"id": "001", "name": "WIN-DC-01", "ip": "10.20.1.10"},
        "rule": {
            "id": "5710",
            "level": 13,
            "description": "SSH brute force authentication failure",
            "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"]},
        },
        "data": {
            "srcip": "198.51.100.77",
            "dstip": "10.20.1.10",
            "dstuser": "admin",
            "win": {"eventdata": {"image": "powershell.exe", "targetUserName": "svc_sql"}},
        },
        "syscheck": {"path": "/etc/passwd"},
        "full_log": "Failed password for invalid user admin from 198.51.100.77 port 51234 ssh2",
        "bytes": 400,
    }
    cybershark_upload = {
        "@timestamp": now_iso,
        "id": "CS-UPL-3A02",
        "event_id": "CS-UPL-3A02",
        "org_id": "ORG-CYBERSHARK",
        "host": "LINUX-WEB-02",
        "host_ip": "10.20.1.25",
        "agent_id": "002",
        "severity": "high",
        "rule_id": "CS-901",
        "rule_name": "Web SQLi Probe",
        "mitre_technique": "T1190",
        "mitre_tactic": "Initial Access",
        "src_ip": "203.0.113.88",
        "dst_ip": "10.20.1.25",
        "user": "www-data",
        "process_name": "nginx",
        "file_path": "/var/www/html/index.php",
        "message": "Detected SQL injection payload on /login",
        "upload_batch_id": "UPL-STAGE3A01",
        "bytes": 800,
    }
    other_tenant_doc = {
        "@timestamp": now_iso,
        "id": "TENANT2-DOC-3A03",
        "event_id": "TENANT2-DOC-3A03",
        "org_id": "ORG-TENANT2",
        "host": "TENANT2-HOST",
        "severity": "critical",
        "src_ip": "192.0.2.50",
        "user": "t2_user",
        "message": "Tenant 2 isolated security alert",
        "bytes": 100,
    }
    return [engine_alert, cybershark_upload, other_tenant_doc]


def test_stage3a_csql_aliasing_dsl_compilation_and_unified_execution():
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    docs = _sample_unified_docs(now_iso)

    mock_client = MagicMock()

    def _fake_os_search(index, body, ignore_unavailable=True):
        assert index == UNIFIED_SEARCH_INDEX_PATTERN
        # Enforce tenant clause simulation on fixture docs
        return {
            "took": 4,
            "hits": {"total": {"value": len(docs)}, "hits": [{"_source": d} for d in docs]},
            "aggregations": {"timeline": {"buckets": []}},
        }

    mock_client.search.side_effect = _fake_os_search

    prev_os_en = settings.OPENSEARCH_ENABLED
    prev_wz_url = settings.WAZUH_INDEXER_URL
    prev_client = opensearch_service._client
    prev_client_url = opensearch_service._client_url
    try:
        settings.OPENSEARCH_ENABLED = True
        settings.WAZUH_INDEXER_URL = "https://mock-indexer:9200"
        opensearch_service._client = mock_client
        opensearch_service._client_url = settings.resolved_indexer_url

        # 1. Verify Engine Alert aliasing (host, host_ip, agent_id, bidirectional severity<->rule.level, rule_id, rule, mitre, tactic, src_ip CIDR, user, process, file, message)
        r_eng = csql_engine.execute(
            'search host="WIN-DC-01" AND host_ip="10.20.1.10" AND agent_id="001" '
            'AND severity="critical" AND rule_id="5710" AND rule contains "brute force" '
            'AND mitre="T1110.001" AND tactic="Credential Access" AND src_ip="198.51.100.0/24" '
            'AND user="admin" AND process="powershell*" AND file="/etc/passwd" AND message contains "Failed password"',
            org_id="ORG-CYBERSHARK",
            time_range="Last 24 Hours",
        )
        assert r_eng["success"] is True
        assert r_eng["indexer_connected"] is True
        assert r_eng["index_pattern"] == UNIFIED_SEARCH_INDEX_PATTERN
        assert r_eng["total_hits"] == 1
        row = r_eng["results"][0]
        assert row["host"] == "WIN-DC-01"
        assert row["severity"] == "critical"
        assert row["rule_id"] == "5710"
        assert "raw_event" in row
        assert "timeline" in r_eng and "field_facets" in r_eng and "compiled_dsl" in r_eng
        assert r_eng["field_facets"]["host"]["coverage"] == 100.0

        # 2. Verify Upload Batch alias + CyberShark log fields + NOT Tenant 2 leakage
        r_upl = csql_engine.execute(
            'search batch_id="UPL-STAGE3A01" AND severity IN ("high", "critical") AND NOT host="TENANT2-HOST"',
            org_id="ORG-CYBERSHARK",
            time_range="Last 24 Hours",
        )
        assert r_upl["total_hits"] == 1
        assert r_upl["results"][0]["host"] == "LINUX-WEB-02"
        assert r_upl["results"][0]["batch_id"] == "UPL-STAGE3A01"

        # 3. Verify compiled DSL bidirectional severity -> rule.level mapping
        dsl = compile_to_opensearch_dsl('search severity="critical" AND host="WIN-DC-01"', org_id="ORG-CYBERSHARK")
        dsl_str = json.dumps(dsl)
        assert "rule.level" in dsl_str
        assert "agent.name" in dsl_str

        # 4. Verify full piped analytics across unified stream
        r_stats = csql_engine.execute(
            'search (severity="critical" OR severity="high") | where rule.level >= 8 '
            '| eval sev_tag=if(severity="critical","P1","P2") '
            '| stats count, dc(src_ip) as uniq_ip, sum(bytes) as tot, avg(bytes) as avg_b, min(bytes) as min_b, max(bytes) as max_b, values(user) as users by host '
            '| sort -tot | head 5',
            org_id="ORG-CYBERSHARK",
        )
        assert r_stats["count"] == 2
        assert r_stats["results"][0]["host"] == "LINUX-WEB-02"
        assert r_stats["results"][0]["tot"] == 800.0

        r_tc = csql_engine.execute('search * | timechart span=1h count by severity', org_id="ORG-CYBERSHARK")
        assert len(r_tc["results"]) >= 1

        r_top = csql_engine.execute('search * | top 5 src_ip', org_id="ORG-CYBERSHARK")
        assert len(r_top["results"]) == 2

        r_rare = csql_engine.execute('search * | rare 5 dst_ip', org_id="ORG-CYBERSHARK")
        assert len(r_rare["results"]) == 2

        r_proj = csql_engine.execute('search * | dedup host | sort +host | tail 2 | fields host, severity, src_ip', org_id="ORG-CYBERSHARK")
        assert len(r_proj["results"]) == 2
        assert set(r_proj["results"][0].keys()) == {"host", "severity", "src_ip"}

        # 5. Verify regex + wildcard != operators
        r_rx = csql_engine.execute('search message regex "injection|password" AND host != "UNKNOWN*"', org_id="ORG-CYBERSHARK")
        assert r_rx["total_hits"] == 2

        # 6. Strict org_id isolation: Tenant 2 must ONLY see TENANT2-HOST
        r_t2 = csql_engine.execute('search *', org_id="ORG-TENANT2")
        assert r_t2["total_hits"] == 1
        assert r_t2["results"][0]["host"] == "TENANT2-HOST"
    finally:
        settings.OPENSEARCH_ENABLED = prev_os_en
        settings.WAZUH_INDEXER_URL = prev_wz_url
        opensearch_service._client = prev_client
        opensearch_service._client_url = prev_client_url
        opensearch_service._client_url = prev_client_url


def test_stage3a_indexer_unreachable_honesty_and_zero_brand_leak():
    tok = _token_for_user_id("CSDSADMIN_1011")
    hdrs = {"Authorization": f"Bearer {tok}"}

    prev_os_en = settings.OPENSEARCH_ENABLED
    prev_wz_url = settings.WAZUH_INDEXER_URL
    prev_client = opensearch_service._client
    prev_client_url = opensearch_service._client_url
    mock_client = MagicMock()
    mock_client.search.side_effect = ConnectionError("Indexer TCP :9200 refused")
    try:
        settings.OPENSEARCH_ENABLED = True
        settings.WAZUH_INDEXER_URL = "https://unreachable-indexer:9200"
        opensearch_service._client = mock_client
        opensearch_service._client_url = settings.resolved_indexer_url

        res = csql_engine.execute('search severity="critical"', org_id="ORG-CYBERSHARK")
        assert res["success"] is True
        assert res["indexer_connected"] is False
        assert res["results"] == []
        assert "unreachable" in (res["indexer_error"] or "").lower()
        assert "wazuh" not in (res["indexer_error"] or "").lower()

        logs_res = client.post("/api/v1/logs/search", headers=hdrs, json={"query": "ssh"})
        assert logs_res.status_code == 200
        lj = logs_res.json()
        assert lj["indexer_connected"] is False
        assert lj["events"] == []
        assert "wazuh" not in (lj.get("indexer_error") or "").lower()
    finally:
        settings.OPENSEARCH_ENABLED = prev_os_en
        settings.WAZUH_INDEXER_URL = prev_wz_url
        opensearch_service._client = prev_client
        opensearch_service._client_url = prev_client_url


def test_stage3a_nl_to_csql_translation_validation_and_grounding():
    tag = uuid.uuid4().hex[:6].upper()
    batch_id = f"UPL-NL{tag}"
    host_name = f"NL-HOST-{tag}"
    event_store.add_event({
        "id": f"EVT-NL3A-{tag}",
        "orgId": "ORG-CYBERSHARK",
        "host": host_name,
        "severity": "critical",
        "outcome": "failure",
        "source": "CyberShark FIM",
        "file_path": "/etc/shadow",
        "mitre": "T1059.001",
        "upload_batch_id": batch_id,
        "rawLog": f"Failed ssh login attempt on {host_name} modified file",
    })

    for prompt in [
        f"Show critical failed SSH brute force events on {host_name}",
        f"Find FIM file modifications on {host_name}",
        f"Search uploaded batch {batch_id} by host",
        "Hunt MITRE T1059.001 activity",
    ]:
        plan = nl_search_engine.translate_to_csql(prompt, org_id="ORG-CYBERSHARK")
        assert plan["csqlValid"] is True
        assert csql_engine.parse(plan["generatedCsql"])["valid"] is True
        assert "Query:" in plan["explanation"]

    exec_nl = nl_search_engine.parse_and_execute(f"Show failed SSH brute force on {host_name}", org_id="ORG-CYBERSHARK")
    assert exec_nl["csqlValid"] is True
    assert exec_nl["totalCount"] >= 1
    assert f"EVT-NL3A-{tag}" in exec_nl["evidenceGroundingIds"]


def test_stage3a_search_logs_hunts_promotion_and_zero_wazuh_leak():
    tok1 = _token_for_user_id("CSDSADMIN_1011")
    tok2 = _token_for_user_id("CSDS_TENANT2_USER")
    hdrs1 = {"Authorization": f"Bearer {tok1}"}
    hdrs2 = {"Authorization": f"Bearer {tok2}"}

    tag = uuid.uuid4().hex[:6].upper()
    batch_id = f"UPL-API{tag}"
    event_store.add_event({
        "id": f"EVT-API3A-{tag}",
        "orgId": "ORG-CYBERSHARK",
        "host": f"API-HOST-{tag}",
        "severity": "high",
        "process_name": "powershell.exe",
        "process_cmd": "powershell.exe -EncodedCommand SQBFAFgA",
        "upload_batch_id": batch_id,
        "rawLog": f"Batch {batch_id} powershell cradle",
    })

    # 1. GET /search & GET /logs with batch_id & q params
    srch_get = client.get(f"/api/v1/search?q=batch_id%3D%22{batch_id}%22", headers=hdrs1)
    assert srch_get.status_code == 200, srch_get.text
    sj = srch_get.json()
    assert sj["success"] is True
    assert sj["total_hits"] >= 1
    assert sj["results"][0]["batch_id"] == batch_id

    logs_get = client.get(f"/api/v1/logs?batch_id={batch_id}", headers=hdrs1)
    assert logs_get.status_code == 200, logs_get.text
    assert logs_get.json()["total"] >= 1

    # 2. Fields metadata & Threat Hunts list zero brand leak check
    flds = client.get("/api/v1/search/fields", headers=hdrs1)
    assert flds.status_code == 200
    assert "wazuh" not in flds.text.lower()
    field_names = {f["name"] for f in flds.json()["fields"]}
    assert {"host", "severity", "mitre", "file", "batch_id"}.issubset(field_names)

    hunts = client.get("/api/v1/search/hunts", headers=hdrs1)
    assert hunts.status_code == 200
    assert hunts.json()["total"] >= 16
    assert "wazuh" not in hunts.text.lower()

    # 3. POST /search/hunts/{id}/run
    run_hunt = client.post("/api/v1/search/hunts/HUNT-01/run", headers=hdrs1, json={"timeRange": "Last 24 Hours"})
    assert run_hunt.status_code == 200, run_hunt.text
    rj = run_hunt.json()
    assert rj["success"] is True
    assert rj["hunt"]["id"] == "HUNT-01"
    assert rj["count"] >= 1

    # 4. Bookmark creation -> Tenant 2 isolation -> Promote Incident with Audit Trail
    bm = client.post(
        "/api/v1/search/bookmarks",
        headers=hdrs1,
        json={
            "huntId": "HUNT-01",
            "title": f"Powershell Hunt {tag}",
            "query": rj["query"],
            "eventIds": [f"EVT-API3A-{tag}"],
            "severity": "critical",
        },
    )
    assert bm.status_code == 200
    bm_id = bm.json()["id"]

    t2_promo = client.post(f"/api/v1/search/bookmarks/{bm_id}/promote-incident", headers=hdrs2, json={})
    assert t2_promo.status_code in (403, 404)

    promo = client.post(f"/api/v1/search/bookmarks/{bm_id}/promote-incident", headers=hdrs1, json={"severity": "CRITICAL"})
    assert promo.status_code == 200, promo.text
    inc_id = promo.json()["incident"]["id"]
    assert f"EVT-API3A-{tag}" in promo.json()["incident"]["evidenceIds"]

    db = SessionLocal()
    try:
        inc_row = db.query(IncidentModel).filter(IncidentModel.id == inc_id).first()
        assert inc_row is not None
        audit_row = db.query(AuditEntryModel).filter(
            AuditEntryModel.entity_id == inc_id,
            AuditEntryModel.action == "HUNT_BOOKMARK_PROMOTED",
        ).first()
        assert audit_row is not None
    finally:
        db.close()
