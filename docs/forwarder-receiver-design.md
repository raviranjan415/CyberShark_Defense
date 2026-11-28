# CyberShark Defense AI — Forwarder & Receiver Architecture

## 1. Universal Forwarder Subsystem (`cybershark_forwarder/`)

CyberShark Defense AI incorporates a native lightweight telemetry forwarder providing functional equivalence to the Splunk Universal Forwarder and the Wazuh Agent (`ossec-agentd`).

### Architecture Components
- **`buffer.py` (`MemoryDiskBuffer`)**:
  - Implements a bounded FIFO queue in memory with spillover accounting.
  - Exposes `enqueue()`, `get_batch()`, `acknowledge()`, and `metrics`.
  - Tracks dropped events when capacity is exceeded (`tests/test_forwarder.py::test_buffer_capacity_and_loss_counter`).
- **`collectors/file_tailer.py` (`FileTailerCollector`)**:
  - Performs non-blocking log tailing of active files (e.g., Linux syslog, auth.log, Apache/Nginx access logs).
  - Maintains persistent byte-offset checkpoints in `.checkpoints.json`.
  - Resumes exact offset positions across restarts without duplicate retransmission.
- **`collectors/system_collector.py` (`SystemMetricsCollector`)**:
  - Gathers CPU, Memory, Disk utilization, and OS kernel telemetry.
- **`collectors/telemetry_generator.py` (`SecurityTelemetryCollector`)**:
  - Generates verified security events for integration testing and controlled pipeline validation.
- **`client.py` (`ForwarderClient`)**:
  - Communicates over HTTPS/TLS with the CyberShark Receiver.
  - Implements exponential backoff with jitter upon network disconnection or receiver backpressure.

---

## 2. Ingestion Receiver Subsystem (`backend/api/routers/forwarders.py`)

### Endpoints
- **Enrollment**: `POST /api/v1/forwarders/enroll`
  - Authenticates forwarder provisioning key.
  - Issues a unique agent identity (`FWD-xxxx`) and authentication token.
- **Batch Ingestion**: `POST /api/v1/forwarders/{forwarder_id}/events`
  - Validates authentication token.
  - Validates schema format (`SecurityEventCreate`).
  - Writes events to `EventStore` in real-time.
  - Triggers detection evaluation asynchronously.
  - Acknowledges batch acceptance with HTTP 200 and ingestion count.
- **Heartbeat & Health**: `POST /api/v1/forwarders/{forwarder_id}/heartbeat`
  - Updates forwarder status, buffer usage, and telemetry rate (EPS).
- **Listing & Metrics**: `GET /api/v1/forwarders`
  - Lists registered agents, online/offline status, IP addresses, and versions.
