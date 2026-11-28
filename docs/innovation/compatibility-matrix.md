# CyberShark Innovation Compatibility Matrix (Phase 11)

| Existing Subsystem | Integration Point with Investigation Orchestrator | Verified Behaviour | Status |
| :--- | :--- | :--- | :--- |
| **Auth & RBAC (`deps.py`)** | `require_permission("INVESTIGATE_INCIDENTS")` + `get_current_tenant_id` | Blocks unauthenticated (401) and L1/Employee (403); scopes queries to `org_id` | **COMPATIBLE** |
| **EventStore & CSQL** | `event_store.query_events(org_id=...)` | Queries real stored events; generates valid CSQL hunt queries | **COMPATIBLE** |
| **Threat Intelligence DB** | `ThreatIntelligenceModel` lookup by `org_id` & IP | Enriches incident IPs against live tenant IOCs | **COMPATIBLE** |
| **Evidence & Graph (`dfir/`)** | `EvidenceModel` + `evidence_graph_service.build_case_graph` | Reads integrity status without mutating original evidence | **COMPATIBLE** |
| **SOAR & Audit** | `/readiness` pre-check + `log_audit_event` | Enforces Evidence-Before-Action prerequisite and logs every run | **COMPATIBLE** |
