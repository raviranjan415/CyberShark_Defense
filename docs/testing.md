# CyberShark Defense — Testing & Verification Strategy

## 1. Test Architecture
Tests are implemented using `pytest` and `httpx` for the backend, Vitest/React Testing for the frontend, and Playwright for end-to-end integration flows.

---

## 2. Test Categories & Suites

### 2.1 Forwarder Unit & Resiliency Tests (`tests/test_forwarder.py`)
- **Collection**: Verifies accurate file offset tailing, log rotation handling, and checkpoint serialization.
- **Offline Buffering**: Confirms bounded local queue writes when receiver is offline; verifies zero data loss upon reconnection.
- **Backoff & Retries**: Verifies exponential backoff intervals and jitter on HTTP 503/network error.
- **Loss Counters**: Verifies loss metrics are incremented when local storage reaches maximum capacity.

### 2.2 Receiver & API Security Tests (`tests/test_receiver.py` & `tests/test_auth.py`)
- **Forwarder Authentication**: Verifies rejection of unknown/revoked tokens with HTTP 401/403.
- **Rate Limiting & Request Sizing**: Confirms oversized payloads (> 5MB) receive HTTP 413.
- **Session Expiration & Revocation**: Validates server-side session revocation prevents further API calls.
- **RBAC**: Asserts L1 Analysts cannot approve SOAR actions or manage forwarder enrollments.

### 2.3 Event Store & Natural Language Search Tests (`tests/test_search.py`)
- **Indexing Accuracy**: Asserts events are correctly indexed across inverted tables and time ranges.
- **AST Query Planning**: Validates extraction of entities (IP, user, host, severity, time window).
- **Evidence Grounding**: Confirms search response citations match actual persisted event IDs.
- **Zero Hallucination**: Asserts non-existent queries yield empty results without fabricated records.

### 2.4 Detection Engine Tests (`tests/test_detection.py`)
- **Brute Force Detection**: Validates triggering after threshold failed logins within 5 minutes.
- **Failed Followed by Success**: Validates correlation of failure sequence followed by success from same IP.
- **Suspicious PowerShell**: Asserts immediate critical alert generation on encoded command patterns.

---

## 3. Mandatory End-to-End Acceptance Test Procedure
1. Initialize FastAPI backend and in-process event store.
2. Enroll authorized test forwarder (`FWD-WIN-01`).
3. Forwarder collects and submits legitimate authentication failure batch.
4. Receiver authenticates, normalizes, hashes, and indexes events.
5. Ingest additional events matching the brute-force threshold.
6. Verify detection engine creates Alert `DET-AUTH-001` with supporting event IDs.
7. Execute natural language query: *"Show failed logins from FWD-WIN-01"*.
8. Verify returned results match the exact ingested event IDs.
