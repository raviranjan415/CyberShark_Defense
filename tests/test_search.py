import datetime
import time
import pytest
from backend.engine.event_store import event_store
from backend.engine.nl_search import nl_search_engine

def test_event_store_indexing_and_query():
    now_ts = datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"
    test_id = f"EVT-SEARCH-{int(time.time() * 1000)}"
    test_event = {
        "id": test_id,
        "timestamp": now_ts,
        "eventType": "Failed Login (Brute Force Anomaly)",
        "severity": "critical",
        "source": "Windows",
        "host": "WEB-SRV-01",
        "user": "administrator",
        "sourceIp": "198.51.100.24",
        "destinationIp": "10.10.2.45",
        "rawLog": "Event 4625 Logon Failure",
    }
    event_store.add_event(test_event)

    # Query by host
    results, total = event_store.query_events(host="WEB-SRV-01", limit=10)
    assert total >= 1
    assert any(e["id"] == test_id for e in results)

    # Query by source IP
    results, total = event_store.query_events(source_ip="198.51.100.24", limit=10)
    assert total >= 1
    assert any(e["id"] == test_id for e in results)

def test_natural_language_search_parsing_and_grounding():
    now_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    test_id = f"EVT-NL-{int(time.time() * 1000)}"
    event_store.add_event({
        "id": test_id,
        "timestamp": now_ts,
        "eventType": "powershell execution bypass",
        "severity": "critical",
        "source": "EDR",
        "host": "DESKTOP-001",
        "user": "administrator",
        "sourceIp": "10.10.4.112",
        "rawLog": "powershell.exe -enc SQBFAFgA",
    })

    query = "Show suspicious powershell from DESKTOP-001"
    response = nl_search_engine.parse_and_execute(query)

    assert response["interpretedIntent"] == "Suspicious Process & Script Execution"
    assert any(e["value"] == "DESKTOP-001" for e in response["extractedEntities"])
    assert test_id in response["evidenceGroundingIds"]
    assert len(response["results"]) >= 1

def test_natural_language_zero_hallucination():
    query = "Show alien malware from mars-station-999"
    response = nl_search_engine.parse_and_execute(query)
    # Must honestly report zero matching evidence IDs
    assert response["totalCount"] == 0
    assert len(response["evidenceGroundingIds"]) == 0
    assert len(response["results"]) == 0

def test_event_aggregations_and_stats():
    # Ingest varied events
    event_store.add_event({
        "id": "EVT-STAT-01",
        "severity": "critical",
        "source": "Linux",
        "host": "LINUX-SRV-01",
        "eventType": "sudo privilege escalation",
    })
    event_store.add_event({
        "id": "EVT-STAT-02",
        "severity": "high",
        "source": "Nginx",
        "host": "WEB-SRV-01",
        "eventType": "sql injection attempt",
    })

    stats = event_store.get_aggregations(time_window_hours=24, top_n=10000)
    assert "total_events" in stats
    assert stats["total_events"] >= 2
    assert "by_severity" in stats
    assert "critical" in stats["by_severity"]
    assert "by_host" in stats
    assert "LINUX-SRV-01" in stats["by_host"]
    assert "timeline" in stats
    assert len(stats["timeline"]) == 12
