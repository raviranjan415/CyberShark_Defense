import datetime
import sqlite3
from sqlalchemy import create_engine, text
from fastapi.testclient import TestClient

from backend.main import app
from backend.database.migrations.runner import (
    sqlite_safe_backup,
    verify_schema_compatibility,
    run_pending_migrations,
)

client = TestClient(app)


def test_old_schema_detection_backup_migration_idempotency_and_preservation(tmp_path):
    """
    Task 7: Create an old-schema SQLite DB missing the 4 ForwarderModel columns,
    verify detection, create SQLite backup, run migration twice (idempotent),
    and confirm existing forwarder row & REVOKED state are 100% preserved.
    """
    old_db = tmp_path / "old_cybershark.db"
    conn = sqlite3.connect(str(old_db))
    conn.execute(
        """
        CREATE TABLE forwarders (
            id VARCHAR(64) PRIMARY KEY,
            org_id VARCHAR(64) NOT NULL,
            hostname VARCHAR(128) NOT NULL,
            ip_address VARCHAR(64) NOT NULL,
            os_type VARCHAR(64) NOT NULL,
            version VARCHAR(32) NOT NULL,
            config_version VARCHAR(32) NOT NULL,
            auth_token_hash VARCHAR(256) NOT NULL,
            status VARCHAR(32) NOT NULL,
            revoked_at DATETIME,
            last_error VARCHAR(256),
            events_collected INTEGER,
            events_delivered INTEGER,
            events_failed INTEGER,
            pending_events INTEGER,
            buffer_utilization FLOAT,
            last_heartbeat DATETIME,
            last_event_time DATETIME,
            assigned_asset_id VARCHAR(64),
            collection_policies TEXT,
            monitored_sources TEXT,
            created_at DATETIME
        )
        """
    )
    conn.execute(
        """
        INSERT INTO forwarders (
            id, org_id, hostname, ip_address, os_type, version, config_version,
            auth_token_hash, status, revoked_at, events_delivered, created_at
        ) VALUES (
            'FWD-E6C19BBF', 'ORG-CYBERSHARK', 'DESKTOP-3G3BHBB', '192.168.1.50', 'Windows',
            '1.1.0', '1.0', 'oldhash123', 'REVOKED', '2026-11-28 06:02:07', 100, '2026-11-28 05:59:46'
        )
        """
    )
    conn.commit()
    conn.close()

    eng = create_engine(f"sqlite:///{old_db}", connect_args={"check_same_thread": False})

    # 1. Detect missing columns
    before = verify_schema_compatibility(eng)
    assert before["compatible"] is False
    assert set(before["missing_columns"]["forwarders"]) >= {
        "enrolled_at",
        "last_authenticated_at",
        "last_event_indexed_at",
        "credential_rotated_at",
    }

    # 2. WAL-safe SQLite backup
    bak_path = tmp_path / "old_cybershark.db.bak"
    sqlite_safe_backup(str(old_db), str(bak_path))
    assert bak_path.exists() and bak_path.stat().st_size > 0

    # 3. Run migration -> adds missing columns cleanly
    m1 = run_pending_migrations(eng)
    assert m1["compatible"] is True
    assert "forwarders.enrolled_at" in m1["applied_columns"]

    # 4. Idempotent second run -> no duplicate errors, 0 new columns
    m2 = run_pending_migrations(eng)
    assert m2["compatible"] is True
    assert m2["applied_columns"] == []

    # 5. Existing row & REVOKED state preserved
    with eng.connect() as c:
        row = c.execute(
            text("SELECT id, hostname, status, auth_token_hash, events_delivered, enrolled_at FROM forwarders WHERE id='FWD-E6C19BBF'")
        ).fetchone()
        assert row is not None
        assert row[0] == "FWD-E6C19BBF"
        assert row[1] == "DESKTOP-3G3BHBB"
        assert row[2] == "REVOKED"
        assert row[3] == "oldhash123"
        assert row[4] == 100
        assert row[5] is not None


def test_ready_endpoint_reports_schema_compatible():
    r = client.get("/api/v1/ready")
    assert r.status_code == 200
    body = r.json()
    assert body["schema"]["compatible"] is True
