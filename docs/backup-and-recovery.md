# CyberShark Defense AI — Backup, Disaster Recovery & Data Retention

## 1. Backup Procedures

### Relational Metadata (PostgreSQL / SQLite)
- **Schedule**: Nightly automated full backups with WAL (Write-Ahead Logging) archiving.
- **Scope**: User accounts, RBAC policies, connector configurations, alerts, incident records, audit logs, and SOAR execution records.
- **Command**:
  ```bash
  # PostgreSQL dump
  pg_dump -U cybershark -Fc cybershark_defense > /backups/db_backup_$(date +%Y%m%d).dump
  ```

### Telemetry Index & Checkpoints
- **Forwarder Checkpoints**: Persisted locally in `.checkpoints.json`. If forwarder process crashes, upon restart it reads the byte offset and resumes without data loss or replay.
- **Event Retention Policy**: Configurable default retention of 90 days for hot telemetry, 365 days for cold audit-grade archives.

---

## 2. Disaster Recovery & Reconciliation
- **Recovery Time Objective (RTO)**: < 15 minutes.
- **Recovery Point Objective (RPO)**: < 5 minutes.
- In the event of backend unavailability, universal forwarders buffer events locally in bounded disk FIFO queues until receiver connectivity is restored.
