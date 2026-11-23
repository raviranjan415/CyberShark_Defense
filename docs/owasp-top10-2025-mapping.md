# CyberShark Defense — OWASP Top 10:2025 Security Controls & Verification Mapping

This document provides a technical mapping between the official **OWASP Top 10:2025** application security risks, the defensive controls implemented in CyberShark Defense, automated test verification cases, and disclosed architectural limitations.

---

## 1. A01:2025 — Broken Access Control
- **Threat Vector**: An attacker or unauthorized role (e.g. L1 Analyst or Employee) accesses administrative endpoints, executes SOAR containment actions, modifies alert states, or extracts telemetry outside their organizational domain.
- **Implemented Defensive Controls**:
  - Deny-by-default role-based access control (RBAC) enforced server-side on all sensitive API routes via `require_permission()` and `require_role()` FastAPI dependencies in [`backend/api/deps.py`](file:///d:/OneDrive/Desktop/Capstone%20Project/backend/api/deps.py).
  - Explicit role-to-permission mapping (`SUPER_ADMIN`, `L3_ANALYST`, `L2_ANALYST`, `L1_ANALYST`, `AUDITOR`, `EMPLOYEE`).
  - SOAR action approvals restricted exclusively to `L3_ANALYST` or `SUPER_ADMIN`.
  - User status validation (`ACTIVE`, `SUSPENDED`, `LOCKED`) checked on every authenticated request.
- **Test Case**: `tests/test_rbac_controls.py::test_l1_analyst_forbidden_soar_approval` & `tests/test_rbac_controls.py::test_suspended_user_rejection`.
- **Known Limitations**: Initial academic release uses single-tenant scoping; multi-tenant organizational boundary isolation is scheduled for enterprise deployment.

---

## 2. A02:2025 — Security Misconfiguration
- **Threat Vector**: Insecure HTTP headers, permissive CORS wildcard policies, exposed stack traces, default unauthenticated administrative access.
- **Implemented Defensive Controls**:
  - Strict HTTP Security Headers middleware in [`backend/main.py`](file:///d:/OneDrive/Desktop/Capstone%20Project/backend/main.py):
    - `X-Content-Type-Options: nosniff`
    - `X-Frame-Options: DENY`
    - `X-XSS-Protection: 1; mode=block`
    - `Strict-Transport-Security: max-age=31536000; includeSubDomains`
    - `Referrer-Policy: strict-origin-when-cross-origin`
    - `Permissions-Policy: geolocation=(), microphone=(), camera=()`
  - Explicit CORS origin allowlist (`http://localhost:5173`, `http://localhost:3000`) instead of wildcard `*`.
  - Mock development bypass fixtures removed from production authentication flows.
- **Test Case**: `tests/test_security_headers.py::test_security_headers_present`.
- **Known Limitations**: Self-signed TLS certificate in local standalone mode; production deployments must mount valid certificates issued by enterprise PKI or Let's Encrypt.

---

## 3. A03:2025 — Software Supply Chain Failures
- **Threat Vector**: Compromised upstream dependencies, malicious third-party packages, outdated vulnerable packages in Python or Node.js.
- **Implemented Defensive Controls**:
  - Exact version pinning in `package.json` with lockfiles (`package-lock.json`).
  - Minimal trusted Python dependencies (`fastapi`, `uvicorn`, `pydantic`, `sqlalchemy`, `argon2-cffi`, `pyjwt`, `httpx`, `psutil`).
  - Automated dependency vulnerability scanning capability via `pip audit` and `npm audit`.
- **Test Case**: Verified dependency import tree in isolated `venv` environment.
- **Known Limitations**: Requires continuous CI/CD pipeline dependency update scans for emerging zero-day vulnerabilities.

---

## 4. A04:2025 — Cryptographic Failures
- **Threat Vector**: Weak password hashing (MD5/SHA1/unsalted SHA256), plaintext password storage, token forgery, missing payload integrity checks.
- **Implemented Defensive Controls**:
  - Password hashing implemented using state-of-the-art **Argon2id** (`argon2-cffi`, Type.ID, $m=65536, t=2, p=1$).
  - Constant-time verification to prevent timing side-channel attacks.
  - JWT tokens signed with HMAC-SHA256 and configurable server secrets.
  - SHA-256 cryptographic content hashes computed for every normalized security event and forensic evidence record.
- **Test Case**: `tests/test_auth.py::test_argon2id_password_hashing` & `tests/test_search.py::test_event_store_indexing_and_query`.
- **Known Limitations**: JWT secret keys stored in environment variables; production enterprise clusters should integrate HashiCorp Vault or AWS KMS for automated key rotation.

---

## 5. A05:2025 — Injection
- **Threat Vector**: SQL injection via search queries, Command injection through SOAR execution parameters, Prompt injection in natural language AI search.
- **Implemented Defensive Controls**:
  - Parameterized database operations through SQLAlchemy ORM; zero string-concatenated SQL queries.
  - Strict AST query planning in [`backend/engine/nl_search.py`](file:///d:/OneDrive/Desktop/Capstone%20Project/backend/engine/nl_search.py): raw user input is parsed into typed entity tokens (`IP`, `ASSET`, `USER`, `SEVERITY`) and validated before execution.
  - LLM prompt isolation: telemetry logs are passed within structured boundary blocks, with strict instructions prohibiting execution of arbitrary commands or scripts.
  - SOAR response parameters restricted to strict allowlisted actions (`ISOLATE_ENDPOINT`, `REVOKE_USER_SESSION`, `BLOCK_IP_FIREWALL`).
- **Test Case**: `tests/test_injection_defense.py::test_sql_injection_rejection` & `tests/test_search.py::test_natural_language_zero_hallucination`.
- **Known Limitations**: Complex multi-hop LLM tool calls require secondary validation wrappers when external AI providers are attached.

---

## 6. A06:2025 — Insecure Design
- **Threat Vector**: Unchecked automated containment actions causing enterprise denial-of-service, unverified telemetry causing alert floods, uncalibrated AI confidence leading to false escalations.
- **Implemented Defensive Controls**:
  - Deterministic-first detection architecture: rule-based detections establish ground truth before AI provides contextual assistance.
  - Mandatory human approval gate in the SOAR pipeline (`PB-001`, `PB-002`) with simulated blast-radius analysis.
  - Persistent disk-bounded queue with checkpointing in [`cybershark_forwarder/buffer.py`](file:///d:/OneDrive/Desktop/Capstone%20Project/cybershark_forwarder/buffer.py) to prevent unmonitored event loss during network interruptions.
- **Test Case**: `tests/test_soar.py::test_soar_approval_and_verification` & `tests/test_forwarder.py::test_buffer_capacity_and_loss_counter`.
- **Known Limitations**: Blast-radius estimates are modeled based on asset criticality and network segment rather than live router topology.

---

## 7. A07:2025 — Authentication Failures
- **Threat Vector**: Credential stuffing, brute-force password guessing, user enumeration via unequal response times or distinct error messages, session fixation.
- **Implemented Defensive Controls**:
  - IP-based rate limiting & automatic lockout after 5 consecutive failures within 5 minutes (`LOCKED_IPS` with 15-minute cooldown).
  - Generic authentication errors ("Invalid email or password") returned with constant-time dummy password hashing on non-existent accounts.
  - Server-side session revocation blacklist (`REVOKED_TOKENS`) for immediate invalidation upon logout.
  - Minimum 8-character password enforcement.
- **Test Case**: `tests/test_auth.py::test_login_rate_limiting` & `tests/test_auth.py::test_generic_auth_errors`.
- **Known Limitations**: Multi-Factor Authentication (MFA / TOTP) recommended for enterprise production deployment.

---

## 8. A08:2025 — Software or Data Integrity Failures
- **Threat Vector**: Tampered log files, forged telemetry from unauthorized nodes, unauthorized modification of evidence items or audit entries.
- **Implemented Defensive Controls**:
  - Forwarder token-based enrollment: agents must authenticate with an enrollment token to receive unique device credentials.
  - Cryptographic content hashes (`hashSha256`) calculated upon event receipt and checked against the persistent evidence store.
  - Tamper-evident audit logging for all SOAR actions and administrative modifications.
- **Test Case**: `tests/test_e2e_acceptance.py::test_mandatory_end_to_end_acceptance` & `tests/test_receiver.py::test_forwarder_enrollment_invalid_token`.
- **Known Limitations**: Host OS kernel-level tampering requires TPM 2.0 remote attestation for cryptographic machine identity.

---

## 9. A09:2025 — Security Logging and Alerting Failures
- **Threat Vector**: Telemetry dropped without notice during outages, security incidents undetected due to missing logs, unmonitored connector disconnections.
- **Implemented Defensive Controls**:
  - Offline event queueing on forwarder with persistent file offsets; drops are explicitly accounted for in `dropped_count` loss counters.
  - Per-forwarder and per-connector heartbeat monitoring reporting EPS, lag, processed events, and buffer utilization.
  - Real-time live monitor streaming events and EPS pulse metrics via WebSocket (`/ws`).
- **Test Case**: `tests/test_forwarder.py::test_buffer_capacity_and_loss_counter` & `tests/test_receiver.py::test_batch_event_ingestion`.
- **Known Limitations**: Log retention policy currently bounded by local disk capacity (100,000 events default).

---

## 10. A10:2025 — Mishandling of Exceptional Conditions
- **Threat Vector**: Unhandled exceptions leaking database connection strings, stack traces exposed to clients, server crashes on malformed event JSON.
- **Implemented Defensive Controls**:
  - FastAPI global exception handlers returning uniform JSON error responses with standard HTTP status codes (`400`, `401`, `403`, `404`, `413`, `429`, `500`).
  - Request payload size limits (`MAX_EVENT_PAYLOAD_BYTES = 5MB`, `MAX_BATCH_SIZE = 500`).
  - Graceful degradation: failure in one connector or collector does not interrupt the primary ingestion queue or event search engine.
- **Test Case**: `tests/test_receiver.py::test_health_endpoint` & `tests/test_forwarder.py::test_buffer_enqueue_and_batch_retrieval`.
- **Known Limitations**: SQLite database requires file locking in concurrent environments; PostgreSQL is the recommended multi-worker deployment target.
