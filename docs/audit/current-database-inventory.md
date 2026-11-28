# CyberShark Defense AI — Current Database Inventory (Phase 1)

**Audit Date:** 2026-11-25  
**ORM / Engine:** SQLAlchemy (`backend/database/session.py`, `backend/database/models.py`)  
**Default Connection:** `sqlite:///./cybershark.db` (`check_same_thread=False`, `timeout=30`, `pool_pre_ping=True`)

---

## 1. Registered Tables (37 Tables in `Base.metadata.tables`)

| Category | Table Name | Primary Key | Tenant Column (`org_id`) | Notes & Observations |
| :--- | :--- | :--- | :--- | :--- |
| **IAM & Auth** | `organizations` | `id` | N/A (is org) | Multi-tenant org definitions (`ORG-CYBERSHARK`, `ORG-TENANT2`). |
| | `users` | `id` | Yes | Argon2id `password_hash`, `role`, `status`, `failed_login_attempts`, `locked_until`, `mfa_enabled`, `mfa_secret`. |
| | `user_emails` | `id` | No | Secondary alias emails per user. |
| | `roles` | `id` | Yes | 10+ canonical system roles. |
| | `permissions` | `code` | No | Granular permission catalog. |
| | `role_permissions` | `id` | No | Role-to-permission mapping table. |
| | `user_role_assignments` | `id` | No | Explicit user role assignment audit. |
| | `sessions` | `id` | Yes | Active/revoked JWT `token_hash`, IP, UA, expiry. |
| | `trusted_devices` | `id` | No | Remember-device fingerprint & revocation tracking. |
| | `password_reset_requests` | `id` | No | Hashed reset tokens & expiry. |
| | `login_attempts` | `id` | No | IP + identifier login success/failure history. |
| | `invitations` | `id` | Yes | Pending org user invitations. |
| **Collection** | `forwarders` | `id` | Yes | Enrolled agents, `auth_token_hash`, heartbeat, buffer stats, policies. |
| | `connectors` | `id` | Yes | External data source configs, EPS, lag, parser, field mapping. |
| **SIEM Core** | `assets` | `id` | Yes | Monitored endpoints, IP, MAC, OS, `risk_score`, `evidence_trust_score`, `status`. |
| | `alerts` | `id` | Yes | Detection alerts with MITRE tactic/technique, confidence, `evidence_ids`. |
| | `detection_rules` | `id` | Yes | Rule logic (`CSQL`/`SIGMA`/etc.), version, precision/recall, TP/FP counts. |
| | `saved_searches` | `id` | Yes | User saved queries, mode, cron schedule. |
| | `threat_indicators` | `id` | Yes | **Seeded in DB, but ignored by `threats.py` router!** |
| | `vulnerabilities` | `id` | Yes | CVE records, CVSS, affected assets, remediation plan. |
| | `model_feedback` | `id` | Yes | Analyst TP/FP feedback and rule tuning proposals. |
| **SOC / IR** | `incidents` | `id` | Yes | 8-stage `lifecycle_phase`, SLA, escalation level, tasks, approvals, timeline. |
| | `investigations` | `id` | Yes | Analyst investigation workspaces, entity graph JSON, notes. |
| | `escalation_records` | `id` | Yes | Multi-tier handover records with `transferred_context_json`. |
| | `soar_actions` | `id` | Yes | Containment actions, blast radius, approval status, rollback details. |
| | `playbooks` | `id` | Yes | Playbook definitions & JSON steps. |
| | `report_records` | `id` | Yes | Generated SIEM/compliance report metadata. |
| | `audit_entries` | `id` | Yes | Tamper-evident `hash_sha256` audit log. |
| **DFIR & Graph** | `evidence_items` | `id` | Yes | SHA-256 hash, working copy parent, `legal_hold`, `integrity_status`. |
| | `chain_of_custody_entries` | `id` | Yes | Immutable custody transfer & verification log. |
| | `forensic_jobs` | `id` | Yes | Async DFIR job state, progress, parameters, results, resource usage. |
| | `forensic_reports` | `id` | Yes | 22-section forensic dossiers with epistemic separation. |
| | `mitre_techniques` | `id` | No | MITRE ATT&CK v15.1 technique catalog. |
| | `mitre_mappings` | `id` | Yes | Entity-to-technique mappings with confidence & validation state. |
| | `evidence_graph_nodes` | `id` | Yes | 22 normalized entity types with risk/trust scores. |
| | `evidence_graph_edges` | `id` | Yes | Evidence-referenced graph relationships. |

---

## 2. Database & Persistence Limitations

1. **No Raw Events Table**: Security events are NOT stored in SQL/Postgres/SQLite; they live in `./data/events.jsonl` and `EventStore` RAM (`max_events=100000`). Events beyond 100k are evicted from RAM, and JSONL has no indexed disk lookup or compression/rotation.
2. **No Alembic Migration Versioning**: `backend/main.py` calls `Base.metadata.create_all(bind=engine)` at startup; `backend/database/migrate.py` exists but schema evolution is manual.
3. **JSON-in-Text Columns**: Extensive use of serialized JSON strings (`evidence_ids`, `tasks_json`, `affected_asset_ids`, `chain_of_custody_json`) limits relational querying and indexing.
4. **SQLite Single-Writer Bottleneck**: Under concurrent multi-forwarder ingestion + DFIR worker updates + SOAR commits, SQLite write-locks will contend without WAL mode or PostgreSQL migration.
