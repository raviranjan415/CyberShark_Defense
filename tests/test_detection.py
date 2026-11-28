import pytest
from backend.engine.detection_engine import detection_engine
from backend.database.session import SessionLocal
from backend.database.models import AlertModel

def test_brute_force_detection_rule():
    source_ip = "203.0.113.88"
    db = SessionLocal()
    initial_alerts = db.query(AlertModel).filter(AlertModel.category == "Credential Access").count()
    db.close()

    # Ingest 5 failed authentications from the same source IP
    for i in range(5):
        event = {
            "id": f"EVT-BF-{i}",
            "eventType": "Failed Login",
            "source": "Windows",
            "host": "DESKTOP-001",
            "user": "administrator",
            "sourceIp": source_ip,
            "rawLog": f"EventID 4625 Logon Failure attempt {i}",
        }
        detection_engine.process_event(event)

    db = SessionLocal()
    new_alerts = db.query(AlertModel).filter(AlertModel.category == "Credential Access").count()
    db.close()

    assert new_alerts > initial_alerts

def test_suspicious_powershell_detection():
    event = {
        "id": "EVT-PS-DETECT",
        "eventType": "Process Creation",
        "source": "EDR",
        "host": "DESKTOP-001",
        "user": "administrator",
        "sourceIp": "10.10.4.112",
        "rawLog": "powershell.exe -enc aWV4IChOZXctT2JqZWN0IE5ldC5XZWJDbGllbnQp",
    }
    db = SessionLocal()
    initial_alerts = db.query(AlertModel).filter(AlertModel.category == "Execution").count()
    db.close()

    detection_engine.process_event(event)

    db = SessionLocal()
    new_alerts = db.query(AlertModel).filter(AlertModel.category == "Execution").count()
    db.close()

    assert new_alerts > initial_alerts

def test_threat_intel_ioc_match():
    # Indicator 198.51.100.24 is Cozy Bear APT-29 C2 node in THREAT_INDICATORS
    test_event = {
        "id": "EVT-TI-DETECT-99",
        "eventType": "Network Ingress Connection",
        "source": "Firewall/IDS",
        "host": "GATEWAY-01",
        "user": "system",
        "sourceIp": "198.51.100.24",
        "destinationIp": "10.10.1.5",
        "rawLog": "SRC=198.51.100.24 DST=10.10.1.5 PROTO=TCP DPT=443",
    }
    db = SessionLocal()
    initial_alerts = db.query(AlertModel).filter(AlertModel.category == "Threat Intelligence").count()
    db.close()

    detection_engine.process_event(test_event)

    db = SessionLocal()
    new_alerts = db.query(AlertModel).filter(AlertModel.category == "Threat Intelligence").count()
    ti_alert = db.query(AlertModel).filter(AlertModel.category == "Threat Intelligence").order_by(AlertModel.timestamp.desc()).first()
    db.close()

    assert new_alerts > initial_alerts
    assert ti_alert is not None
    assert "198.51.100.24" in ti_alert.title
    assert "EVT-TI-DETECT-99" in ti_alert.evidence_ids
