import re, pathlib, datetime
import pytest
from backend.engine import severity_map as sm
from backend.engine.rule_catalog import CATALOG, to_markdown
from backend.engine.csql_engine import _level_to_severity
from backend.engine.ueba import analyze_user_behaviour, compute_entity_risk, risk_level


def test_wazuh_bands_match_csql_engine():
    for lvl in range(0, 16):
        assert sm.wazuh_level_to_canonical(lvl) == _level_to_severity(lvl)


@pytest.mark.parametrize("sev,sentinel,syslog", [("info","Informational",6),("low","Low",5),("medium","Medium",4),("high","High",3),("critical","High",2)])
def test_platform_mappings(sev, sentinel, syslog):
    assert sm.to_sentinel_severity(sev) == sentinel and sm.to_syslog_severity(sev) == syslog
    assert sm.wazuh_level_to_canonical(sm.to_wazuh_level(sev)) in (sev, "low")


def test_splunk_urgency_is_monotonic():
    order = ["informational", "low", "medium", "high", "critical"]
    sevs = ["info", "low", "medium", "high", "critical"]
    pris = ["informational", "low", "medium", "high", "critical"]
    for p in pris:
        vals = [order.index(sm.splunk_urgency(s, p)) for s in sevs]
        assert vals == sorted(vals)
    for s in sevs:
        vals = [order.index(sm.splunk_urgency(s, p)) for p in pris if p != "informational"]
        assert vals == sorted(vals)


def test_cvss_bands_and_certin_deadline():
    assert [sm.cvss_to_canonical(x) for x in (0, 3.9, 4.0, 7.0, 9.0)] == ["info", "low", "medium", "high", "critical"]
    t = datetime.datetime(2026, 12, 9, 10, 0, tzinfo=datetime.timezone.utc)
    assert sm.certin_report_deadline(t) - t == datetime.timedelta(hours=6)


def test_every_emitted_rule_has_catalog_entry():
    src = pathlib.Path("backend/engine/detection_engine.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'rule_id="(DET-[A-Z]+-\d+)"', src))
    assert emitted and emitted <= set(CATALOG), emitted - set(CATALOG)
    for rid, r in CATALOG.items():
        for k in ("techniques", "nistCsf2", "iso27001_2022", "cisV8", "certIn", "falsePositives", "tuning"):
            assert r.get(k), (rid, k)
    assert "DET-AUTH-001" in to_markdown()


def _login(i, user, ip):
    return {"id": i, "user": user, "sourceIp": ip, "eventType": "User Login Success"}


def test_ueba_no_false_positive_for_internal_roaming_and_flags_external():
    roam = [_login("a", "u1", "10.0.0.1"), _login("b", "u1", "10.0.0.2")]
    assert analyze_user_behaviour(roam) == []
    ext = [_login("a", "u2", "10.0.0.1"), _login("b", "u2", "198.51.100.9")]
    assert [a["type"] for a in analyze_user_behaviour(ext)] == ["MULTI_SOURCE_LOGIN"]
    lateral = [_login(str(i), "u3", f"10.0.0.{i}") for i in range(1, 6)]
    assert [a["type"] for a in analyze_user_behaviour(lateral)] == ["POSSIBLE_LATERAL_MOVEMENT"]


def test_entity_risk_ignores_closed_alerts_and_caps():
    class A:  # minimal alert stand-in
        def __init__(s, sev, st="OPEN"): s.severity, s.status, s.asset_hostname, s.confidence_score, s.technique_id = sev, st, "H1", 100, "T1"
    out = compute_entity_risk([A("critical"), A("critical"), A("critical"), A("high", "CLOSED")], [])
    assert out[0]["riskScore"] == 100.0 and out[0]["alertCount"] == 3 and out[0]["riskLevel"] == "critical"
    assert risk_level(10) == "low"


def test_published_default_secrets_are_never_used():
    from backend.config import settings
    assert settings.JWT_SECRET != "CyberShark-SOC-SuperSecretKey-2026-ProductionSafe" and len(settings.JWT_SECRET) >= 32
    assert settings.ENROLLMENT_TOKEN != "CYBERSHARK-ENROLL-SECRET-2026"
