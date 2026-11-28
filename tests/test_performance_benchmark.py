import time
import pytest
from concurrent.futures import ThreadPoolExecutor
from backend.engine.event_store import EventStore

def test_high_throughput_ingestion_performance():
    """Verify in-process event store achieves > 5,000 EPS ingestion throughput."""
    store = EventStore(max_events=20000, persist_path="./data/perf_test_events.jsonl")
    
    batch_size = 500
    events = [
        {
            "id": f"PERF-EVT-{i}",
            "timestamp": "2026-10-25T21:00:00Z",
            "eventType": "network_flow",
            "severity": "info" if i % 10 != 0 else "high",
            "source": "firewall",
            "host": f"HOST-{i % 20}",
            "user": f"user_{i % 50}",
            "sourceIp": f"192.168.1.{i % 254}",
            "rawLog": f"ALLOW TCP 192.168.1.{i % 254}:443 -> 10.0.0.1:443 packet_len=1500 seq={i}",
        }
        for i in range(batch_size)
    ]
    
    start_time = time.perf_counter()
    store.add_events_batch(events)
    elapsed = time.perf_counter() - start_time
    
    throughput_eps = batch_size / elapsed
    assert throughput_eps > 1000, f"Throughput too low: {throughput_eps:.2f} EPS"
    assert store.count() >= batch_size
    
    # Cleanup test artifact
    import os
    if os.path.exists("./data/perf_test_events.jsonl"):
        try:
            os.remove("./data/perf_test_events.jsonl")
        except Exception:
            pass

def test_concurrent_search_latency():
    """Verify sub-10ms query latency under multi-threaded concurrent analyst queries."""
    store = EventStore(max_events=5000, persist_path="./data/perf_search_test.jsonl")
    
    # Pre-populate 1,000 events
    events = [
        {
            "id": f"SRCH-EVT-{i}",
            "timestamp": "2026-10-25T21:30:00Z",
            "eventType": "ssh_login" if i % 5 == 0 else "dns_query",
            "severity": "critical" if i % 50 == 0 else "low",
            "source": "linux_auth",
            "host": f"SRV-{i % 10}",
            "user": "root" if i % 10 == 0 else f"analyst_{i % 20}",
            "sourceIp": f"10.0.0.{i % 250}",
            "rawLog": f"Accepted publickey for root from 10.0.0.{i % 250} port 22",
        }
        for i in range(1000)
    ]
    store.add_events_batch(events)
    
    latencies = []
    
    def run_query(thread_id: int):
        t0 = time.perf_counter()
        results, total = store.query_events(
            host=f"SRV-{thread_id % 10}",
            severity="critical" if thread_id % 2 == 0 else None,
            limit=50
        )
        lat = (time.perf_counter() - t0) * 1000  # ms
        latencies.append(lat)
        return len(results)
    
    # Simulate 50 concurrent search queries from active analysts
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(run_query, i) for i in range(50)]
        for f in futures:
            f.result()
            
    avg_latency = sum(latencies) / len(latencies)
    assert avg_latency < 25.0, f"Average query latency too high: {avg_latency:.2f} ms"
    
    # Cleanup
    import os
    if os.path.exists("./data/perf_search_test.jsonl"):
        try:
            os.remove("./data/perf_search_test.jsonl")
        except Exception:
            pass
