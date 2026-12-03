import json
import threading
import time
from unittest.mock import patch
import httpx
from fastapi.testclient import TestClient

from backend.main import app
from backend.config import detect_lan_ipv4_candidates, detect_primary_lan_ip, is_private_lan_host, settings
from cybershark_forwarder.client import ForwarderHTTPClient
from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.collectors.snapshot_collector import SystemSnapshotCollector
from cybershark_forwarder.collectors.windows_event_collector import (
    DEFAULT_WINDOWS_CHANNELS,
    WindowsEventLogCollector,
)
from cybershark_forwarder.config import ForwarderConfig
from backend.engine.detection_engine import DetectionEngine
from cybershark_forwarder.forwarder import CyberSharkForwarder
from cybershark_forwarder.severity import normalize_raw_os_level, normalize_severity_level, raw_os_level_to_severity

client = TestClient(app)


def _admin_headers():
    r = client.post("/api/v1/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_lan_target_selection_and_installer_generation():
    hdrs = _admin_headers()
    assert is_private_lan_host("192.168.1.25") is True
    assert is_private_lan_host("10.38.158.44") is True
    assert is_private_lan_host("127.0.0.1") is False

    fake_cands = [
        {"ip": "10.38.158.44", "interface": "Wi-Fi", "isPrimary": True, "isVirtual": False},
        {"ip": "192.168.206.1", "interface": "VMware Network Adapter VMnet1", "isPrimary": False, "isVirtual": True},
    ]
    assert detect_primary_lan_ip(fake_cands) == "10.38.158.44"

    prev_pub = settings.PUBLIC_SERVER_URL
    prev_inst = settings.INSTALLER_BASE_URL
    try:
        settings.PUBLIC_SERVER_URL = ""
        settings.INSTALLER_BASE_URL = ""
        with patch("backend.api.routers.forwarders.detect_lan_ipv4_candidates", return_value=fake_cands):
            lan_res = client.post(
                "/api/v1/forwarders/generate-token",
                headers=hdrs,
                json={"targetScope": "lan"},
            )
            assert lan_res.status_code == 200, lan_res.text
            d = lan_res.json()
            assert d["installerStatus"] == "INSTALLER_AVAILABLE"
            assert d["primaryLanIp"] == "10.38.158.44"
            assert d["serverUrl"] == f"http://10.38.158.44:{settings.BACKEND_PORT}"
            assert "10.38.158.44" in d["installCommandWindows"]
            assert "New-NetFirewallRule" in d["firewallRuleCommand"]
            assert d["expiresAt"].endswith("Z")
            assert "+00:00Z" not in d["expiresAt"]

            local_res = client.post(
                "/api/v1/forwarders/generate-token",
                headers=hdrs,
                json={"targetScope": "local"},
            )
            assert local_res.status_code == 200
            assert local_res.json()["serverUrl"] == f"http://127.0.0.1:{settings.BACKEND_PORT}"
    finally:
        settings.PUBLIC_SERVER_URL = prev_pub
        settings.INSTALLER_BASE_URL = prev_inst


def test_stale_state_file_recovery_and_transport_reset_and_loop_resilience(tmp_path):
    hdrs = _admin_headers()
    buf_dir = tmp_path / "buf"
    state_file = buf_dir / "forwarder_state.json"
    buf_dir.mkdir(parents=True, exist_ok=True)
    # Write orphaned stale forwarder ID not present in DB
    state_file.write_text(
        json.dumps({"forwarder_id": "FWD-STALE999", "secret_token": "FWD_SEC_INVALID", "hostname": "HOST-STALE"}),
        encoding="utf-8",
    )

    cfg = ForwarderConfig(
        server_url="http://testserver",
        enrollment_token="",
        buffer_dir=str(buf_dir),
        state_file=str(state_file),
    )
    http_client = ForwarderHTTPClient(cfg)
    http_client.client = client
    assert http_client.enroll() is False
    assert http_client.credential_state == "UNREGISTERED"
    assert cfg.forwarder_id == ""

    # Fresh enrollment + transport error recovery check
    tok = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()["enrollmentToken"]
    cfg2 = ForwarderConfig(
        server_url="http://testserver",
        enrollment_token=tok,
        buffer_dir=str(buf_dir),
        state_file=str(state_file),
    )
    resilient_client = ForwarderHTTPClient(cfg2)
    resilient_client.client = client
    assert resilient_client.enroll() is True
    assert resilient_client.credential_state == "ENROLLED"

    # Simulated transient TransportError on first heartbeat attempt triggers clean retry on 2nd attempt
    real_post = client.post
    calls = {"count": 0}

    def flaky_post(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise httpx.TransportError("transient socket reset")
        return real_post(*args, **kwargs)

    with patch.object(resilient_client.client, "post", side_effect=flaky_post):
        assert resilient_client.send_heartbeat({"eventsCollected": 1, "bufferUtilization": 0.0}) is True
        assert calls["count"] == 2

    # Failing collector inside CyberSharkForwarder daemon must NOT terminate the loop
    class CrashingCollector(BaseCollector):
        def __init__(self):
            self.collection_errors = {}
        def start(self):
            pass
        def stop(self):
            pass
        def collect(self):
            raise RuntimeError("simulated transient collector exception")

    fwd_cfg = ForwarderConfig(
        server_url="http://testserver",
        enrollment_token="",
        buffer_dir=str(buf_dir),
        state_file=str(state_file),
        flush_interval_seconds=0.1,
        heartbeat_interval_seconds=0.1,
    )
    fwd = CyberSharkForwarder(fwd_cfg)
    fwd.collectors = [CrashingCollector()]
    fwd.client.client = client

    t = threading.Thread(target=fwd.start, kwargs={"run_once": False}, daemon=True)
    t.start()
    time.sleep(0.35)
    assert t.is_alive() is True
    assert "CrashingCollector" in fwd.loop_errors
    fwd.stop()
    t.join(timeout=2.0)


def test_windows_14_channels_xml_sysmon_security_and_5_tier_severity(tmp_path):
    assert len(DEFAULT_WINDOWS_CHANNELS) == 14
    assert "Microsoft-Windows-Sysmon/Operational" in DEFAULT_WINDOWS_CHANNELS
    assert "Microsoft-Windows-PowerShell/Operational" in DEFAULT_WINDOWS_CHANNELS
    assert "Microsoft-Windows-Windows Defender/Operational" in DEFAULT_WINDOWS_CHANNELS
    assert "Microsoft-Windows-WMI-Activity/Operational" in DEFAULT_WINDOWS_CHANNELS
    assert "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational" in DEFAULT_WINDOWS_CHANNELS

    collector = WindowsEventLogCollector(bookmark_file=str(tmp_path / "bm.json"), auto_discover_channels=False)

    # 1. INFO: Security 4624 Routine Logon -> agent reports raw OS level 'info'
    xml_4624 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><Level>0</Level>
      <TimeCreated SystemTime="2026-11-29T10:00:00Z"/><EventRecordID>101</EventRecordID>
      <Channel>Security</Channel><Computer>HOST-A</Computer></System>
      <EventData><Data Name="TargetUserName">alice</Data><Data Name="TargetDomainName">CORP</Data>
      <Data Name="LogonType">2</Data><Data Name="IpAddress">10.0.0.12</Data></EventData></Event>"""
    ev_4624 = collector._parse_event_xml(xml_4624, "Security")
    assert ev_4624["severity"] in ("info", "warning", "error", "critical")
    assert ev_4624["severity"] == "info"
    assert ev_4624["user"] == "CORP\\alice"
    assert ev_4624["sourceIp"] == "10.0.0.12"

    # 2. Agent reports raw OS level only; central DetectionEngine computes 5-tier business severity
    xml_4625 = xml_4624.replace("<EventID>4624</EventID>", "<EventID>4625</EventID>").replace("<EventRecordID>101</EventRecordID>", "<EventRecordID>102</EventRecordID>").replace("<Level>0</Level>", "<Level>3</Level>")
    ev_4625 = collector._parse_event_xml(xml_4625, "Security")
    assert ev_4625["severity"] == "warning"
    assert raw_os_level_to_severity(win_level=3) == "warning"
    assert DetectionEngine.compute_central_severity("low", win_event_id=4625) == "low"

    # 3. Central 5-tier escalation on explicit credentials / asset criticality / watchlist
    assert DetectionEngine.compute_central_severity("medium", win_event_id=4648) == "medium"
    assert DetectionEngine.compute_central_severity("medium", asset_criticality="critical", win_event_id=4648) == "high"
    assert DetectionEngine.compute_central_severity("low", watchlist_hits=["WL-IP"]) == "high"

    # 4. System 7045 New Service Installed -> raw OS level 'error' when Level=2
    xml_7045 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Service Control Manager"/><EventID>7045</EventID><Level>2</Level>
      <TimeCreated SystemTime="2026-11-29T10:02:00Z"/><EventRecordID>200</EventRecordID>
      <Channel>System</Channel><Computer>HOST-A</Computer></System>
      <EventData><Data Name="ServiceName">EvilSvc</Data><Data Name="ImagePath">C:\\Temp\\evil.exe</Data></EventData></Event>"""
    ev_7045 = collector._parse_event_xml(xml_7045, "System")
    assert ev_7045["severity"] == "error"
    assert ev_7045["serviceName"] == "EvilSvc"

    # 5. CRITICAL: Sysmon Event 10 targeting lsass.exe + collision-free ID + central CRITICAL escalation
    xml_sysmon_10 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>10</EventID><Level>4</Level>
      <TimeCreated SystemTime="2026-11-29T10:03:00Z"/><EventRecordID>101</EventRecordID>
      <Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>HOST-A</Computer></System>
      <EventData><Data Name="SourceImage">C:\\Temp\\dump.exe</Data><Data Name="TargetImage">C:\\Windows\\System32\\lsass.exe</Data>
      <Data Name="ProcessId">4242</Data><Data Name="User">CORP\\attacker</Data></EventData></Event>"""
    ev_sysmon = collector._parse_event_xml(xml_sysmon_10, "Microsoft-Windows-Sysmon/Operational")
    assert ev_sysmon["severity"] == "info"
    assert DetectionEngine.compute_central_severity(ev_sysmon["severity"], win_event_id=10) == "critical"
    assert ev_sysmon["targetImage"].endswith("lsass.exe")

    # Ensure Microsoft-Windows-PowerShell/Operational RecordID 101 doesn't collide with Sysmon RecordID 101
    xml_ps = xml_sysmon_10.replace("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational").replace("<EventID>10</EventID>", "<EventID>4104</EventID>").replace("lsass.exe", "notepad.exe")
    ev_ps = collector._parse_event_xml(xml_ps, "Microsoft-Windows-PowerShell/Operational")
    assert ev_ps["id"] != ev_sysmon["id"]

    # Real snapshot collector produces bounded host snapshot telemetry without fake events
    snap = SystemSnapshotCollector(hostname="HOST-SNAP", interval_seconds=15.0)
    snaps = snap.collect()
    assert len(snaps) == 1
    assert snaps[0]["telemetryKind"] == "snapshot"
    assert snaps[0]["severity"] == "info"
    assert normalize_raw_os_level("high") == "error"
    assert normalize_severity_level("warning") == "low"
    assert normalize_severity_level("INFORMATIONAL") == "info"


def test_forwarder_asset_sync_xdr_detection_posture_and_ai_isolation(tmp_path):
    hdrs = _admin_headers()
    import uuid
    uniq_host = f"LAN-LAPTOP-{uuid.uuid4().hex[:6].upper()}"
    tok = client.post("/api/v1/forwarders/generate-token", headers=hdrs).json()["enrollmentToken"]
    enr = client.post(
        "/api/v1/forwarders/enroll",
        json={
            "enrollmentToken": tok,
            "hostname": uniq_host,
            "ipAddress": "10.38.158.77",
            "osType": "Windows 11",
            "version": "2.0.0",
        },
    )
    assert enr.status_code == 200
    fwd_id = enr.json()["forwarderId"]
    sec = enr.json()["secretToken"]

    # Forwarder automatically created/linked AssetModel row with zero fake vuln counts
    assets = client.get("/api/v1/assets", headers=hdrs).json()
    matched = [a for a in assets if a["hostname"] == uniq_host]
    assert len(matched) == 1
    assert matched[0]["status"] == "ONLINE"
    assert matched[0]["vulnerabilityCount"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}
    initial_risk = matched[0]["riskScore"]

    # Parse real Sysmon 10 lsass.exe XML event and ingest via forwarder
    collector = WindowsEventLogCollector(bookmark_file=str(tmp_path / "bm2.json"), auto_discover_channels=False)
    xml_sysmon = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>10</EventID><Level>4</Level>
      <TimeCreated SystemTime="2026-11-29T12:00:00Z"/><EventRecordID>777</EventRecordID>
      <Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{uniq_host}</Computer></System>
      <EventData><Data Name="SourceImage">C:\\Temp\\mimikatz.exe</Data><Data Name="TargetImage">C:\\Windows\\System32\\lsass.exe</Data>
      <Data Name="ProcessId">8812</Data><Data Name="User">CORP\\alice</Data></EventData></Event>"""
    ev = collector._parse_event_xml(xml_sysmon, "Microsoft-Windows-Sysmon/Operational")
    ev["id"] = f"EVT-SYSMON-{uuid.uuid4().hex[:6].upper()}"
    ev["host"] = uniq_host

    ing = client.post(
        f"/api/v1/forwarders/{fwd_id}/events",
        headers={"Authorization": f"Bearer {sec}"},
        json={"events": [ev]},
    )
    assert ing.status_code == 200
    assert ing.json()["persisted"] == 1

    # Detection engine triggered DET-XDR-001 / DET-PROC-001 & bumped AssetModel riskScore
    alerts = client.get("/api/v1/alerts", headers=hdrs).json()
    assert any(a["assetHostname"] == uniq_host and a["severity"] == "critical" for a in alerts)
    updated_assets = client.get("/api/v1/assets", headers=hdrs).json()
    updated_match = next(a for a in updated_assets if a["hostname"] == uniq_host)
    assert updated_match["riskScore"] > initial_risk

    # Posture & System Health count TELEMETRY_ACTIVE forwarder accurately & use non-hardcoded buffer pct
    posture = client.get("/api/v1/posture/metrics", headers=hdrs).json()
    assert posture["keyIndicators"]["connectedForwarders"] >= 1
    assert posture["keyIndicators"]["connectedDataSources"] >= 1
    sys_health = client.get("/api/v1/system-health/overview", headers=hdrs).json()
    assert sys_health["fleet"]["activeForwarders"] >= 1
    assert sys_health["pipeline"]["bufferUtilizationPercent"] != 1.8

    # AI Analyst returns grounded result with zero fabricated fallback MITRE entries when unrelated
    ai_res = client.post(
        "/api/v1/ai/investigate",
        headers=hdrs,
        json={"query": f"zz_nonexistent_token_{uuid.uuid4().hex[:6]}"},
    ).json()
    assert ai_res["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert ai_res["relatedIncidentIds"] == []
    assert ai_res["mitreTechniques"] == []

