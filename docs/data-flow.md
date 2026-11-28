# CyberShark Defense AI — End-to-End Data Flow Architecture

## 1. Overview

CyberShark Defense AI implements an end-to-end telemetry and security orchestration pipeline inspired by the architectural baselines of Splunk Enterprise Security, Wazuh, and Microsoft Sentinel.

```
[ Security Event Sources ]
 (Linux / Windows / Nginx / Syslog / Cloud)
          │
          ▼
[ CyberShark Universal Forwarder ]
 ├── File Tailers & Telemetry Collectors
 ├── In-Memory & Bounded Disk FIFO Buffer
 ├── Checkpoint Tracking & Offset Commit
 └── Backoff Retry / TLS Client
          │  HTTPS / API Token
          ▼
[ Ingestion Receiver & API Gateway ]
 ├── Forwarder Authentication & Enrollment
 ├── Schema Validation & Normalization
 └── Provenance & Integrity Tagging
          │
          ▼
[ Real-Time Inverted Index & Event Store ]
 ├── Tokenized Inverted Text Index
 ├── Multi-Field Dimensional Index
 └── Timestamp Bisect Timeline
          │
   ┌──────┴───────────────────────────┐
   ▼                                  ▼
[ Deterministic Detection Engine ]   [ Search & Analytics API ]
 ├── Sliding Time Windows             ├── Full-Text Search
 ├── Frequency & Threshold Rules      ├── SPL Query Execution
 ├── Sequence Chaining                ├── Drag & Drop Filtering
 └── Threat Intelligence IOC Matching └── NLP Natural Language Engine
          │                                  │
          ▼                                  ▼
[ Alerts & Correlated Incidents ]   [ Interactive SOC Dashboard ]
 ├── MITRE ATT&CK Mappings           ├── Event Inspector Drawer
 ├── Evidence Graph Construction     ├── Real-Time Metric Telemetry
 └── SOAR Approval-Gated Actions     └── Automated Audit Trail
```

---

## 2. Ingestion Stages

### Stage 1: Collection & Buffering
- **Agent**: `cybershark_forwarder` collects system, auth, and application logs.
- **Buffer**: Thread-safe FIFO queue with capacity tracking (`buffer.py`). When the buffer reaches configured capacity (e.g. 5,000 items), backpressure or oldest-drop loss accounting is triggered.
- **Checkpointing**: Every successfully acknowledged batch persists file byte offsets to disk, preventing duplicate event ingestion across service restarts.

### Stage 2: Transport & Receiver Validation
- **Endpoint**: `POST /api/v1/forwarders/{forwarder_id}/events`
- **Security**: Bearer token authorization validated against active forwarder registration.
- **Batch Processing**: Enforces max batch limits (1,000 events) and schema validation (`SecurityEventCreate`).

### Stage 3: Indexing & Storage
- **EventStore**:
  - Updates timestamp timeline using logarithmic binary search insertion (`bisect.insort`).
  - Indexes dimensions: `host`, `user`, `source`, `severity`, `source_ip`, `event_type`.
  - Tokenizes searchable text for full-text lookup without expensive database table scans.

### Stage 4: Real-Time Detection
- **DetectionEngine**:
  - Evaluates rules on incoming events immediately upon indexing.
  - Maintains stateful sliding windows (e.g. 300 seconds for brute force login attempts).
  - Matches threat intelligence IOCs (malicious IPs, hashes, domains).
  - Automatically raises alerts linked to specific supporting event IDs.

### Stage 5: Incident Correlation & SOAR
- **Case Management**: Correlates alerts sharing common entities (asset, user, IP).
- **SOAR Execution**: Low-risk enrichment is performed autonomously; high-risk actions (host isolation, user lockout, IP blocking) require analyst approval via cryptographic audit record.
