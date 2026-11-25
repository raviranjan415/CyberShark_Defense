# CyberShark Defense AI — Current Test Baseline (Phase 1)

**Audit Date:** 2026-11-25  
**Test Runner:** `pytest` (Python 3.13.17, pytest 9.1.1)  
**Frontend Build:** `tsc && vite build` (TypeScript 5.6.3, Vite 5.4.21)

---

## 1. Existing Automated Test Suite Inventory

| Test File | Test Count | Focus Area | Observed Status (Prior Session Run) |
| :--- | :--- | :--- | :--- |
| `tests/test_25_step_enterprise_workflow.py` | 1 | End-to-end 25-step SIEM/SOC flow | PASSED |
| `tests/test_auth_security.py` | 8 | Argon2id, generic errors, rate limit, session revocation, security headers, RBAC user mgmt, user ID login | PASSED |
| `tests/test_csql_multitenancy.py` | 7 | CSQL pipeline, 3 search modes, tenant isolation, posture, investigations, self-learning, health | PASSED |
| `tests/test_detection.py` | 3 | Brute force, suspicious PowerShell, threat intel IOC match | PASSED |
| `tests/test_dfir_soar_acceptance.py` | 4 | DFIR lifecycle, multi-tier escalation, 12-step SOAR, failure/resilience | PASSED |
| `tests/test_e2e_acceptance.py` | 1 | Mandatory E2E acceptance | PASSED |
| `tests/test_first_production_milestone.py` | 1 | Section 17 production milestone | PASSED |
| `tests/test_forwarder.py` | 3 | Disk buffer enqueue, ack/checkpoint, capacity/drop | PASSED |
| `tests/test_iam_rbac_workflows.py` | 12 | Admin user/role/perm/suspend/device/password/tenant/connector/detection/graph/AI/SOAR | PASSED |
| `tests/test_receiver.py` | 4 | Health, enrollment success/fail, batch ingestion | PASSED |
| `tests/test_search.py` | 4 | EventStore indexing, NL search grounding, zero hallucination, aggregations | PASSED |
| `tests/test_soar.py` | 2 | Playbook listing, SOAR approval & verification | PASSED |
| `tests/test_performance_benchmark.py` | 2 | Performance benchmark tests | **DESELECTED** (`-k "not test_performance_benchmark"`) — not yet baselined in current audit |

---

## 2. Baseline Gaps Identified

1. **Unauthenticated Endpoint Coverage Missing**: No negative tests verify that `/soar/actions/*/approve`, `/events`, `/incidents`, `/evidence`, `/audit`, `/forwarders/*/revoke`, and `/ws` reject unauthenticated requests (they currently return `200 OK` without a token!).
2. **Cross-Tenant Negative Tests Incomplete**: No test verifies that `ORG-TENANT2` receives `[]` (empty list) on `/connectors`, `/alerts`, and `/detection-engine/rules` rather than falling back to `ORG-CYBERSHARK`.
3. **Performance Benchmark Deselected**: `tests/test_performance_benchmark.py` was excluded in prior runs; sustained EPS, p50/p95/p99 search latency, and recovery time must be measured in Phase 8.
4. **Frontend Automated Tests**: Zero active frontend unit/integration tests (`vitest` was removed because it was unconfigured).
