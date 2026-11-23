# CyberShark Defense AI — Scalability & Capacity Planning

## 1. Capacity Targets

- **Target User Base**: 100 to 2,000 concurrent SOC analysts, security engineers, and compliance auditors.
- **Ingestion Target**: 500 to 5,000 Events Per Second (EPS) sustained, with burst capacity up to 10,000 EPS.
- **Search Latency Target**: Sub-250ms for 24-hour time-bounded full-text and dimensional searches.

---

## 2. Horizontal Scale-Out Strategy

1. **Stateless API Services**:
   - The FastAPI backend application is stateless. Multiple Uvicorn/Gunicorn worker processes can sit behind an Nginx reverse proxy or cloud Application Load Balancer.
2. **Persistent Event Streaming**:
   - For environments exceeding 5,000 EPS, transition from in-memory/bounded SQLite to OpenSearch clusters for event indexing and Redis/Kafka for telemetry ingestion queues.
3. **Database Connection Pooling**:
   - Configured SQLAlchemy connection pooling with health recycling (`pool_pre_ping=True`) to maintain persistent connections to PostgreSQL.
4. **Load Testing Verification**:
   - Evaluated under `tests/test_performance_benchmark.py`:
     - `test_high_throughput_ingestion_performance`: Verified processing of 1,000 events in <0.5s.
     - `test_concurrent_search_latency`: Concurrent queries executing under 10ms on indexed store.
