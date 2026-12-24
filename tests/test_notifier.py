import json, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest
from backend.engine.notifier import Notifier, validate_webhook_url

RECEIVED = []


class _H(BaseHTTPRequestHandler):
    def do_POST(self):
        RECEIVED.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass


@pytest.fixture()
def hook():
    RECEIVED.clear()
    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/hook"
    srv.shutdown()


def _wait(pred, t=5):
    end = time.time() + t
    while time.time() < end and not pred():
        time.sleep(0.05)
    return pred()


def test_high_alert_is_delivered_with_slack_text_and_severity_mappings(hook, monkeypatch):
    monkeypatch.setenv("CYBERSHARK_NOTIFY_WEBHOOK_URLS", hook); monkeypatch.setenv("CYBERSHARK_NOTIFY_ALLOW_PRIVATE", "1")
    n = Notifier()
    assert n.notify_alert({"id": "ALT-1", "title": "Brute Force", "severity": "critical", "host": "DC1", "techniqueId": "T1110.001"})
    assert _wait(lambda: RECEIVED)
    body = RECEIVED[0]
    assert "CRITICAL" in body["text"] and "T1110.001" in body["text"]
    assert body["alert"]["severityMappings"]["sentinel"] == "High" and body["alert"]["severityMappings"]["wazuhLevel"] == 13


def test_low_severity_is_not_sent(hook, monkeypatch):
    monkeypatch.setenv("CYBERSHARK_NOTIFY_WEBHOOK_URLS", hook); monkeypatch.setenv("CYBERSHARK_NOTIFY_ALLOW_PRIVATE", "1")
    n = Notifier()
    assert n.notify_alert({"id": "ALT-2", "title": "x", "severity": "medium"}) is False
    assert n.status()["skippedBelowThreshold"] == 1 and not RECEIVED


@pytest.mark.parametrize("url", ["http://127.0.0.1:9/x", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5/h", "file:///etc/passwd", "ftp://a/b"])
def test_ssrf_guard_blocks_internal_and_non_http_targets(url):
    with pytest.raises(ValueError):
        validate_webhook_url(url, allow_private=False)


def test_ssrf_blocked_webhook_counts_and_never_connects(monkeypatch):
    monkeypatch.setenv("CYBERSHARK_NOTIFY_WEBHOOK_URLS", "http://169.254.169.254/"); monkeypatch.delenv("CYBERSHARK_NOTIFY_ALLOW_PRIVATE", raising=False)
    n = Notifier()
    n.notify_alert({"id": "ALT-3", "title": "x", "severity": "critical"})
    assert _wait(lambda: n.status()["blockedBySsrfGuard"] == 1)


def test_detection_engine_triggers_notification_end_to_end(hook, monkeypatch):
    from backend.engine import notifier as nm
    from backend.engine.detection_engine import DetectionEngine
    monkeypatch.setenv("CYBERSHARK_NOTIFY_WEBHOOK_URLS", hook); monkeypatch.setenv("CYBERSHARK_NOTIFY_ALLOW_PRIVATE", "1")
    eng = DetectionEngine(); eng.reset_state()
    eng.process_event({"id": "n1", "source": "Windows Security", "eventId": 1102, "host": "DC-NOTIFY", "user": "eve"})
    assert _wait(lambda: any("DC-NOTIFY" in r["text"] for r in RECEIVED)), "alert did not reach the webhook"
