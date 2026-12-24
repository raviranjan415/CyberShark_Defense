"""Guards against the O(n^2) regression found in the audit (state sweep on every event + 2 DB queries per event)."""
import time
from backend.engine.detection_engine import DetectionEngine, PRUNE_INTERVAL_S


def _events(n, offset=0):
    return [{"id": f"p{offset+i}", "source": "Windows", "eventId": 4688, "host": f"H{i % 300}", "user": f"u{i % 900}",
             "sourceIp": f"10.{i % 250}.{(i // 250) % 250}.{i % 200 + 1}", "dst_port": 443, "dst_ip": f"10.9.{i % 40}.1",
             "rawLog": "routine", "eventType": "Connection"} for i in range(n)]


def _per_event_ms(eng, evs):
    t = time.perf_counter()
    for e in evs:
        eng.process_event(e)
    return (time.perf_counter() - t) / len(evs) * 1000


def test_per_event_cost_does_not_grow_with_state_size():
    eng = DetectionEngine()
    eng._trigger_alert = lambda **kw: None
    small = _per_event_ms(eng, _events(500))
    _per_event_ms(eng, _events(4000, 1000))  # fill state
    large = _per_event_ms(eng, _events(500, 10000))
    assert large < small * 3 + 0.5, f"per-event cost grew {small:.2f}ms -> {large:.2f}ms (superlinear)"
    assert large < 5.0  # generous CI ceiling; typical ~0.5 ms/event (~2,000 EPS single thread)


def test_state_is_bounded_by_sweep():
    eng = DetectionEngine()
    eng._trigger_alert = lambda **kw: None
    for e in _events(1500):
        eng.process_event(e)
    eng._prune_state(time.time() + 3600)  # one hour later everything has expired
    assert not eng._port_scans and not eng._auth_failures_by_ip and PRUNE_INTERVAL_S > 0


def test_rule_cache_invalidates_when_rules_change():
    from backend.database.session import SessionLocal
    from backend.database.models import ThreatIntelligenceModel as ThreatIndicatorModel
    eng = DetectionEngine()
    fired = []
    eng._trigger_alert = lambda **kw: fired.append(kw["rule_id"])
    ev = {"id": "ti1", "source": "Firewall", "sourceIp": "203.0.113.200", "host": "FW", "eventType": "Connection"}
    eng.process_event(ev)           # warms the cache with no indicator present
    assert "DET-TI-001" not in fired
    db = SessionLocal()
    try:
        db.add(ThreatIndicatorModel(id="TI-PERFTEST", org_id="ORG-CYBERSHARK", indicator_type="IP", indicator="203.0.113.200",
                                    name="perf-test", severity="high", threat_actor="x", confidence=90, mitre_techniques="[]", description="perf test indicator"))
        db.commit()
        eng._dedup_cache.clear()
        eng.process_event({**ev, "id": "ti2"})
        assert "DET-TI-001" in fired, "newly added indicator must take effect immediately (cache invalidated)"
    finally:
        db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.id == "TI-PERFTEST").delete()
        db.commit(); db.close()
