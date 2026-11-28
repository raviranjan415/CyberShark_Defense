# CyberShark Defense — Database & Storage Design

## 1. Storage Strategy
CyberShark Defense utilizes a hybrid, high-efficiency storage design:
1. **Relational Database (PostgreSQL / SQLite)**:
   - Manages entities requiring strict ACID guarantees: users, sessions, roles, assets, vulnerabilities, alerts, incidents, evidence metadata, SOAR actions, playbooks, policies, and audit logs.
   - Built with SQLAlchemy ORM and Alembic migrations.
2. **Indexed Event Store (CyberShark Inverted Store / OpenSearch)**:
   - Designed for write-heavy, append-only security telemetry.
   - Maintains memory-mapped inverted indexes for instantaneous filtering across hosts, users, IPs, event types, and time ranges.
   - Preserves raw event payloads and normalized JSON documents.

---

## 2. Relational Entity Schema

### `users`
- `id` (VARCHAR PK)
- `name` (VARCHAR NOT NULL)
- `email` (VARCHAR UNIQUE NOT NULL)
- `password_hash` (VARCHAR NOT NULL)
- `role` (VARCHAR NOT NULL) — e.g. `SUPER_ADMIN`, `L3_ANALYST`, `L2_ANALYST`, `L1_ANALYST`, `AUDITOR`, `EMPLOYEE`
- `department` (VARCHAR NOT NULL)
- `status` (VARCHAR NOT NULL DEFAULT 'ACTIVE')
- `permissions` (JSON NOT NULL)
- `last_login` (DATETIME)
- `created_at` (DATETIME)

### `forwarders`
- `id` (VARCHAR PK)
- `hostname` (VARCHAR NOT NULL)
- `ip_address` (VARCHAR NOT NULL)
- `os_type` (VARCHAR NOT NULL)
- `version` (VARCHAR NOT NULL)
- `secret_token_hash` (VARCHAR NOT NULL)
- `status` (VARCHAR NOT NULL DEFAULT 'ACTIVE') — `ACTIVE`, `DEGRADED`, `OFFLINE`, `REVOKED`
- `events_collected` (INTEGER DEFAULT 0)
- `events_delivered` (INTEGER DEFAULT 0)
- `events_failed` (INTEGER DEFAULT 0)
- `buffer_utilization` (FLOAT DEFAULT 0.0)
- `last_heartbeat` (DATETIME)
- `last_event_time` (DATETIME)
- `created_at` (DATETIME)

### `assets`
- `id` (VARCHAR PK)
- `hostname` (VARCHAR UNIQUE NOT NULL)
- `ip` (VARCHAR NOT NULL)
- `mac_address` (VARCHAR)
- `os` (VARCHAR NOT NULL)
- `type` (VARCHAR NOT NULL) — `SERVER`, `WORKSTATION`, `FIREWALL`, `CLOUD_INSTANCE`, `DATABASE`
- `location` (VARCHAR NOT NULL)
- `risk_score` (INTEGER DEFAULT 0)
- `evidence_trust_score` (INTEGER DEFAULT 100)
- `status` (VARCHAR NOT NULL DEFAULT 'ONLINE') — `ONLINE`, `WARNING`, `OFFLINE`, `ISOLATED`
- `open_ports` (JSON)
- `active_services` (JSON)
- `tags` (JSON)
- `last_seen` (DATETIME)

### `alerts`
- `id` (VARCHAR PK)
- `title` (VARCHAR NOT NULL)
- `severity` (VARCHAR NOT NULL) — `critical`, `high`, `medium`, `low`, `info`
- `category` (VARCHAR NOT NULL)
- `source` (VARCHAR NOT NULL)
- `asset_id` (VARCHAR)
- `asset_hostname` (VARCHAR)
- `mitre_tactic` (VARCHAR)
- `mitre_technique` (VARCHAR)
- `technique_id` (VARCHAR)
- `status` (VARCHAR NOT NULL DEFAULT 'OPEN')
- `confidence_score` (FLOAT NOT NULL)
- `evidence_ids` (JSON)
- `description` (TEXT)
- `created_at` (DATETIME)

### `incidents`
- `id` (VARCHAR PK)
- `title` (VARCHAR NOT NULL)
- `severity` (VARCHAR NOT NULL)
- `status` (VARCHAR NOT NULL DEFAULT 'ACTIVE') — `ACTIVE`, `TRIAGE`, `CONTAINMENT`, `ERADICATION`, `CLOSED`
- `confidence` (FLOAT NOT NULL)
- `assigned_analyst` (VARCHAR)
- `affected_asset_ids` (JSON)
- `affected_asset_names` (JSON)
- `attacker_ips` (JSON)
- `mitre_techniques` (JSON)
- `evidence_ids` (JSON)
- `alert_ids` (JSON)
- `summary` (TEXT)
- `timeline` (JSON)
- `containment_status` (VARCHAR)
- `created_at` (DATETIME)
- `updated_at` (DATETIME)

### `evidence_items`
- `id` (VARCHAR PK)
- `source_identity` (VARCHAR NOT NULL)
- `source_type` (VARCHAR NOT NULL)
- `timestamp` (DATETIME NOT NULL)
- `content_hash_sha256` (VARCHAR NOT NULL)
- `collection_method` (VARCHAR NOT NULL)
- `trust_score` (FLOAT NOT NULL)
- `trust_dimensions` (JSON NOT NULL)
- `integrity_verified` (BOOLEAN DEFAULT TRUE)
- `associated_incidents` (JSON)
- `associated_assets` (JSON)
- `summary` (TEXT)
- `raw_payload_sample` (TEXT)

### `soar_actions`
- `id` (VARCHAR PK)
- `title` (VARCHAR NOT NULL)
- `action_type` (VARCHAR NOT NULL) — `ISOLATE_ENDPOINT`, `REVOKE_USER_SESSION`, `BLOCK_IP_FIREWALL`, etc.
- `target_entity` (VARCHAR NOT NULL)
- `target_type` (VARCHAR NOT NULL)
- `incident_id` (VARCHAR NOT NULL)
- `ai_confidence` (FLOAT NOT NULL)
- `evidence_trust_score` (FLOAT NOT NULL)
- `supporting_evidence_ids` (JSON)
- `blast_radius_summary` (VARCHAR)
- `blast_radius_count` (INTEGER DEFAULT 0)
- `policy_rule` (VARCHAR)
- `policy_allowed` (BOOLEAN DEFAULT TRUE)
- `approval_status` (VARCHAR NOT NULL DEFAULT 'PENDING_APPROVAL')
- `requested_at` (DATETIME NOT NULL)
- `approved_by` (VARCHAR)
- `executed_at` (DATETIME)
- `verification_details` (TEXT)
- `audit_hash` (VARCHAR)

### `audit_entries`
- `id` (VARCHAR PK)
- `timestamp` (DATETIME NOT NULL)
- `actor` (VARCHAR NOT NULL)
- `actor_role` (VARCHAR NOT NULL)
- `action` (VARCHAR NOT NULL)
- `entity_type` (VARCHAR NOT NULL)
- `entity_id` (VARCHAR NOT NULL)
- `evidence_id` (VARCHAR)
- `hash_sha256` (VARCHAR NOT NULL)
- `status` (VARCHAR NOT NULL DEFAULT 'VERIFIED')
- `metadata` (JSON)
