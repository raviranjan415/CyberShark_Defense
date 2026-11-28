# CyberShark Defense AI — Module Dependency & Integration Matrix (Step 5)

| Upstream Module | Downstream Consumer(s) | Integration Mechanism | Data Contract / Verification |
| :--- | :--- | :--- | :--- |
| **API Keys (`auth/api-keys`)** | HEC Ingestion (`/ingest/hec`), Syslog (`/ingest/syslog`), Connectors | `X-API-Key` / `Bearer` SHA-256 hash lookup in `api_keys` | Enforces scope & `org_id` isolation |
| **Forwarders / HEC / Syslog** | `EventStore`, `DetectionEngine`, `WebSocket /ws` | `event_store.add_event` / `add_events_batch` + listeners | Normalized event + SHA-256 digest -> searchable immediately |
| **CSQLEngine & Saved Searches** | Search History, Scheduled Alerts, Detection Engine | `csql_engine.execute` + `run_scheduled_searches` | `alert_on_match` creates `AlertModel` in DB |
| **DetectionEngine & UEBA** | `AlertModel`, Entity Risk Scoring, `ThreatIntelligenceModel` | Real-time `process_event` + `ueba/analyze` + `entity-risk` | Alerts reference real `event_id`s & update asset risk |
| **Alerts** | `IncidentModel`, `InvestigationOrchestrator` | `POST /incidents/group-alerts` | Merges `evidence_ids`, `mitre_techniques`, `affected_asset_ids` |
| **Incidents & Evidence** | `ForensicJobOrchestrator`, `EvidenceGraphService`, `MITREService` | Foreign keys + `case_id` + SHA-256 `evidence_items` | Working copies cloned; tamper check enforced |
| **Playbooks & SOAR** | `AssetModel`, `IncidentModel`, `AuditEntryModel` | `execute_playbook` -> `soar_engine` 12-step EBA -> rollback | Approval required for high-impact steps; audit logged |
| **IAM & RBAC (`deps.py`)** | Every API Router + `/ws` | `get_current_user` + `require_permission` + `verify_tenant_access` | Role/permission changes apply immediately on next request |
