"""
CyberShark Defense AI — Versioned Database Migration Runner & Schema Verifier.
Tracks applied schema versions in `schema_migrations`, performs SQLite-safe backups,
and verifies ORM-to-DB column parity at startup without dropping or resetting data.
"""

import datetime
import os
import sqlite3
from typing import Any, Dict, List
from sqlalchemy import inspect, text

from backend.database.session import engine as default_engine, Base
import backend.database.models  # noqa: F401  Ensure all ORM models are registered

LATEST_MIGRATION_VERSION = "2026.12.24.003"


def sqlite_safe_backup(db_path: str, backup_path: str) -> str:
    """Create a consistent SQLite backup using sqlite3.Connection.backup() (WAL-safe)."""
    os.makedirs(os.path.dirname(os.path.abspath(backup_path)), exist_ok=True)
    src = sqlite3.connect(db_path)
    dst = sqlite3.connect(backup_path)
    try:
        src.backup(dst)
        check = dst.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise RuntimeError(f"Backup integrity_check failed: {check}")
    finally:
        dst.close()
        src.close()
    return backup_path


def verify_schema_compatibility(target_engine=None) -> Dict[str, Any]:
    """Verify every ORM table and column exists in the active database."""
    eng = target_engine or default_engine
    inspector = inspect(eng)
    db_tables = set(inspector.get_table_names())
    missing_tables: List[str] = []
    missing_columns: Dict[str, List[str]] = {}

    for table_name, table in Base.metadata.tables.items():
        if table_name not in db_tables:
            missing_tables.append(table_name)
            continue
        existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
        missing = [col.name for col in table.columns if col.name not in existing_cols]
        if missing:
            missing_columns[table_name] = missing

    return {
        "compatible": (not missing_tables and not missing_columns),
        "missing_tables": missing_tables,
        "missing_columns": missing_columns,
    }


def _sqlite_col_type(col) -> str:
    t = str(col.type).upper()
    if "INT" in t:
        return "INTEGER"
    if "BOOL" in t:
        return "BOOLEAN"
    if "DATE" in t or "TIME" in t:
        return "DATETIME"
    if "FLOAT" in t or "NUMERIC" in t:
        return "REAL"
    return "TEXT"


def run_pending_migrations(target_engine=None) -> Dict[str, Any]:
    """
    Execute idempotent versioned schema upgrades without dropping tables or losing rows.
    """
    eng = target_engine or default_engine
    Base.metadata.create_all(bind=eng)

    inspector = inspect(eng)
    db_tables = set(inspector.get_table_names())
    applied_changes: List[str] = []

    with eng.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version VARCHAR(64) PRIMARY KEY, "
                "description TEXT NOT NULL, "
                "applied_at DATETIME NOT NULL)"
            )
        )

        # Upgrade any existing tables missing newly added ORM columns
        for table_name, table in Base.metadata.tables.items():
            if table_name not in db_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
            for col in table.columns:
                if col.name not in existing_cols:
                    col_type = _sqlite_col_type(col)
                    default_clause = ""
                    if col.default is not None and hasattr(col.default, "arg"):
                        arg = col.default.arg
                        if isinstance(arg, bool):
                            default_clause = f" DEFAULT {1 if arg else 0}"
                        elif isinstance(arg, (int, float)):
                            default_clause = f" DEFAULT {arg}"
                        elif isinstance(arg, str):
                            default_clause = f" DEFAULT '{arg}'"
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col.name} {col_type}{default_clause}"))
                    applied_changes.append(f"{table_name}.{col.name}")

        # Backfill enrolled_at for existing forwarders safely without modifying status/tokens
        if "forwarders" in db_tables:
            conn.execute(text("UPDATE forwarders SET enrolled_at = created_at WHERE enrolled_at IS NULL AND created_at IS NOT NULL"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_forwarders_status ON forwarders (status)"))

        # Phase 3 composite query-performance indexes (strictly idempotent)
        if "alerts" in db_tables:
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_org_ts ON alerts (org_id, timestamp)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_org_status ON alerts (org_id, status)"))
        if "incidents" in db_tables:
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_incidents_org_status_created ON incidents (org_id, status, created_at)"))
        if "forwarder_receipts" in db_tables:
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_forwarder_receipts_org_fwd_created ON forwarder_receipts (org_id, forwarder_id, created_at)"))
        if "pending_detections" in db_tables:
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_pending_detections_due_attempts ON pending_detections (due_at, attempts)"))
        if "audit_entries" in db_tables:
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_org_ts ON audit_entries (org_id, timestamp)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_org_seq ON audit_entries (org_id, chain_seq DESC, timestamp DESC)"))

        existing_ver = conn.execute(
            text("SELECT version FROM schema_migrations WHERE version = :v"),
            {"v": LATEST_MIGRATION_VERSION},
        ).fetchone()
        if not existing_ver:
            conn.execute(
                text("INSERT INTO schema_migrations (version, description, applied_at) VALUES (:v, :d, :t)"),
                {
                    "v": LATEST_MIGRATION_VERSION,
                    "d": "Phase 3 forwarder lifecycle timestamps and composite SOC performance indexes",
                    "t": datetime.datetime.now(datetime.timezone.utc),
                },
            )

    compat = verify_schema_compatibility(eng)
    if not compat["compatible"]:
        raise RuntimeError(f"Database schema incompatible after migration: {compat}")

    return {
        "version": LATEST_MIGRATION_VERSION,
        "applied_columns": applied_changes,
        "compatible": True,
    }
