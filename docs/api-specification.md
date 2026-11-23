# CyberShark Defense AI — REST & WebSocket API Specification

## 1. Global API Conventions

- **Base URL**: `http://localhost:8080/api/v1` (Production: `https://<domain>/api/v1`)
- **Transport**: HTTPS (TLS 1.3) required in production; WebSockets over WSS.
- **Content-Type**: `application/json; charset=utf-8`
- **Authentication**: Bearer Token in HTTP Authorization Header:
  ```http
  Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  ```
- **Standard Error Response**:
  ```json
  {
    "detail": "Descriptive human-readable error explanation",
    "status": 403,
    "timestamp": "2026-10-25T21:00:00.000Z"
  }
  ```

---

## 2. Authentication & Identity Management

### 2.1 Authenticate User (Login)
- **Endpoint**: `POST /api/v1/auth/login`
- **Access**: Public (Subject to IP rate limiting)
- **Request Body**:
  ```json
  {
    "email": "ciso@cybershark.defense",
    "password": "CorrectHorseBatteryStaple2026!"
  }
  ```
- **Responses**:
  - `200 OK`:
    ```json
    {
      "token": "eyJhbGciOiJIUzI1Ni...",
      "user": {
        "id": "USR-001",
        "name": "Sarah Connor",
        "email": "ciso@cybershark.defense",
        "role": "SUPER_ADMIN",
        "department": "Security Leadership",
        "status": "ACTIVE",
        "permissions": ["events:read", "events:export", "alerts:write", "soar:approve", "users:manage"],
        "avatarUrl": "https://images.unsplash.com/...",
        "lastLogin": "2026-10-25T21:00:00Z"
      }
    }
    ```
  - `401 Unauthorized`: `{"detail": "Invalid authentication credentials"}`
  - `429 Too Many Requests`: `{"detail": "IP address temporarily locked due to excessive failed attempts. Try again in 890 seconds."}`

### 2.2 Terminate Session (Logout)
- **Endpoint**: `POST /api/v1/auth/logout`
- **Access**: Authenticated
- **Behavior**: Appends token's `jti` to server-side `REVOKED_TOKENS` blacklist.
- **Response**: `200 OK {"status": "logged_out", "message": "Session token successfully invalidated"}`

### 2.3 Current Authenticated User Profile
- **Endpoint**: `GET /api/v1/auth/me`
- **Access**: Authenticated
- **Response**: `200 OK` (User object matching `UserModel.to_dict()`)

### 2.4 Bootstrap Initial Administrator
- **Endpoint**: `POST /api/v1/auth/bootstrap-admin`
- **Access**: Restricted to initial environment setup (returns `400 Bad Request` once an administrator exists).

---

## 3. Forwarder Lifecycle & Ingestion Endpoints

### 3.1 Enroll New Forwarder Agent
- **Endpoint**: `POST /api/v1/forwarders/enroll`
- **Access**: Forwarder enrollment secret (`Bearer ENROLLMENT_TOKEN`)
- **Request Body**:
  ```json
  {
    "hostname": "DESKTOP-001",
    "ipAddress": "10.10.4.112",
    "osType": "Windows 11 Enterprise (23H2)",
    "version": "1.0.0",
    "enrollmentToken": "CYBERSHARK-ENROLL-SECRET-2026"
  }
  ```
- **Response `200 OK`**:
  ```json
  {
    "success": true,
    "forwarderId": "FWD-A8F932BC",
    "secretToken": "FWD_SEC_4b8f9e1...",
    "config": {
      "pollIntervalSeconds": 2,
      "maxBatchSize": 100,
      "heartbeatIntervalSeconds": 15
    }
  }
  ```

### 3.2 Forwarder Heartbeat & Health Check
- **Endpoint**: `POST /api/v1/forwarders/{forwarder_id}/heartbeat`
- **Access**: Authenticated Forwarder
- **Request Body**:
  ```json
  {
    "eventsCollected": 1420,
    "eventsDelivered": 1420,
    "eventsFailed": 0,
    "pendingEvents": 0,
    "bufferUtilization": 2.5,
    "cpuPercent": 4.2,
    "memoryPercent": 32.1
  }
  ```
- **Response `200 OK`**: `{"status": "acknowledged", "timestamp": "2026-10-25T21:05:00Z"}`

### 3.3 Batch Telemetry Ingestion
- **Endpoint**: `POST /api/v1/forwarders/{forwarder_id}/events`
- **Access**: Authenticated Forwarder
- **Request Body**:
  ```json
  {
    "batchId": "BATCH-89A01B",
    "timestamp": "2026-10-25T21:05:00Z",
    "events": [
      {
        "id": "EVT-1001",
        "timestamp": "2026-10-25T21:04:59Z",
        "eventType": "Failed Login",
        "severity": "high",
        "source": "Windows",
        "host": "DESKTOP-001",
        "user": "administrator",
        "sourceIp": "198.51.100.24",
        "rawLog": "EventID 4625: An account failed to log on."
      }
    ]
  }
  ```
- **Response `200 OK`**:
  ```json
  {
    "status": "success",
    "batchId": "BATCH-89A01B",
    "received": 1,
    "persisted": 1,
    "acceptedIds": ["EVT-1001"],
    "timestamp": "2026-10-25T21:05:01Z"
  }
  ```

---

## 4. Security Events & Log Analytics

### 4.1 Query Filtered Events
- **Endpoint**: `GET /api/v1/events`
- **Access**: Permission `events:read`
- **Query Parameters**:
  - `query` (string, optional): Full-text token search (e.g. `powershell`, `failed`)
  - `severity` (string, optional): Filter by `critical`, `high`, `medium`, `low`, `info`
  - `source` (string, optional): Filter by source system (e.g. `Windows`, `Linux/Syslog`, `EDR`, `Nginx`)
  - `host` (string, optional): Hostname filter
  - `user` (string, optional): Username filter
  - `sourceIp` (string, optional): Source IP address
  - `destinationIp` (string, optional): Destination IP address
  - `page` (int, default: 1): Pagination index
  - `limit` (int, default: 50, max: 500): Page size
- **Response `200 OK`**:
  ```json
  {
    "events": [
      {
        "id": "EVT-1001",
        "timestamp": "2026-10-25T21:04:59Z",
        "eventType": "Failed Login",
        "severity": "high",
        "source": "Windows",
        "host": "DESKTOP-001",
        "user": "administrator",
        "sourceIp": "198.51.100.24",
        "hashSha256": "4a7d...391",
        "status": "processed",
        "rawLog": "EventID 4625: An account failed to log on."
      }
    ],
    "total": 1
  }
  ```

### 4.2 Event Statistical Aggregations & Metrics
- **Endpoint**: `GET /api/v1/events/stats` (alias: `/api/v1/events/aggregations`)
- **Access**: Permission `events:read`
- **Query Parameters**:
  - `timeWindowHours` (int, default: 24, min: 1, max: 168)
- **Response `200 OK`**:
  ```json
  {
    "total_events": 1420,
    "window_events": 850,
    "time_window_hours": 24,
    "eps": 14.8,
    "by_severity": {"critical": 12, "high": 45, "medium": 120, "low": 280, "info": 393},
    "by_event_type": {"Failed Login": 85, "Process Creation": 320, "Network Connection": 445},
    "by_source": {"Windows": 520, "Linux/Syslog": 210, "EDR": 120},
    "by_host": {"DESKTOP-001": 410, "WEB-SRV-01": 290, "DC-01": 150},
    "timeline": [
      {"start": "09:00", "count": 72, "critical": 2, "high": 5},
      {"start": "11:00", "count": 115, "critical": 4, "high": 8}
    ]
  }
  ```

---

## 5. Detections, Incidents, and Evidence

### 5.1 List Active Alerts
- **Endpoint**: `GET /api/v1/alerts`
- **Access**: Permission `alerts:read`
- **Response**: List of Alert records with MITRE ATT&CK tactic/technique and linked evidence IDs.

### 5.2 List Incidents
- **Endpoint**: `GET /api/v1/incidents`
- **Access**: Permission `incidents:read`
- **Response**: List of full Incident objects including timeline entries, affected asset IDs, and confidence scores.

### 5.3 Evidence Trust & Forensic Graph
- **Endpoint**: `GET /api/v1/evidence/graph`
- **Access**: Permission `events:read`
- **Response**: Node-link graph mapping Assets -> Alerts -> Evidence Items -> Threats.

---

## 6. Security Orchestration, Automation, and Response (SOAR)

### 6.1 List Response Playbooks
- **Endpoint**: `GET /api/v1/soar/playbooks`
- **Access**: Permission `soar:simulate`
- **Response**: List of registered playbooks (`PB-001: Host Network Isolation`, `PB-002: Active Directory Account Suspension`, `PB-003: Firewall Perimeter Block`).

### 6.2 Simulate Playbook Execution
- **Endpoint**: `POST /api/v1/policies/simulate/{scenarioId}`
- **Access**: Permission `soar:simulate`
- **Response**: Dry-run simulation details, blast-radius count, and predicted operational disruption.

### 6.3 Approve and Execute Response Action
- **Endpoint**: `POST /api/v1/soar/actions/{action_id}/approve`
- **Access**: Permission `soar:approve` (Super Admin or L3 Analyst)
- **Response**:
  ```json
  {
    "status": "EXECUTED",
    "actionId": "ACT-8921",
    "approvedBy": "Sarah Connor",
    "executedAt": "2026-10-25T21:10:00Z",
    "verificationDetails": "Verified execution of ISOLATE_ENDPOINT on DESKTOP-001. Host status updated to ISOLATED; forwarder telemetry channel active.",
    "auditHash": "7f8b92c4..."
  }
  ```

---

## 7. AI Search & Investigation Intelligence

### 7.1 Natural Language Query Translation & Search
- **Endpoint**: `POST /api/v1/ai/search`
- **Access**: Authenticated Analyst
- **Request Body**:
  ```json
  {
    "query": "Show suspicious powershell commands from DESKTOP-001 in the last 2 hours"
  }
  ```
- **Response `200 OK`**:
  ```json
  {
    "interpretedIntent": "Suspicious Process & Script Execution",
    "extractedEntities": [
      {"type": "HOST", "value": "DESKTOP-001"},
      {"type": "KEYWORD", "value": "powershell"},
      {"type": "TIME_RANGE", "value": "Last 2 Hours"}
    ],
    "astQueryPlan": {
      "filters": {"host": "DESKTOP-001", "query": "powershell"},
      "bounds": {"startEpoch": 1792940000.0, "endEpoch": 1792947200.0, "limit": 50}
    },
    "evidenceGroundingIds": ["EVT-NL-202"],
    "totalCount": 1,
    "groundedSummary": "Identified 1 matching events referencing DESKTOP-001. Telemetry reflects process creation with base64 encoded payload.",
    "results": [...]
  }
  ```

---

## 8. WebSocket Streaming Interface (`/ws`)

- **URL**: `ws://localhost:8080/ws` (Production: `wss://<domain>/ws`)
- **Protocol**: Real-time push stream. Clients receive JSON message frames:
  1. **Live Ingest Event**:
     ```json
     {
       "type": "NEW_EVENT",
       "event": {"id": "EVT-901", "eventType": "Failed Login", "severity": "high", "host": "DESKTOP-001", "timestamp": "2026-10-25T21:12:00Z"}
     }
     ```
  2. **EPS & Pipeline Pulse**:
     ```json
     {
       "type": "EPS_UPDATE",
       "eps": 48.2,
       "totalIndexed": 125400,
       "activeForwarders": 8,
       "timestamp": "2026-10-25T21:12:05Z"
     }
     ```
