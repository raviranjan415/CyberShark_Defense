from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker
from backend.config import settings

# For SQLite, ensure check_same_thread is False for multi-threaded FastAPI handlers and set generous busy timeout.
# Size QueuePool >= AnyIO worker thread count so nested Depends(get_db) + helper SessionLocal() never pool-deadlocks under 50-500+ concurrent users.
import os as _os
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False, "timeout": 30}

_is_memory_sqlite = ":memory:" in settings.DATABASE_URL
_engine_kwargs = {
    "connect_args": connect_args,
    "pool_pre_ping": True,
}
if not _is_memory_sqlite:
    _engine_kwargs["pool_size"] = int(_os.getenv("CYBERSHARK_DB_POOL_SIZE", "64"))
    _engine_kwargs["max_overflow"] = int(_os.getenv("CYBERSHARK_DB_MAX_OVERFLOW", "128"))
    _engine_kwargs["pool_timeout"] = int(_os.getenv("CYBERSHARK_DB_POOL_TIMEOUT", "15"))

engine = create_engine(
    settings.DATABASE_URL,
    **_engine_kwargs,
)

if settings.DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragmas(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.execute("PRAGMA cache_size=-16000")
        finally:
            cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def ensure_schema_columns(target_engine=engine):
    """Safely apply additive columns to existing SQLite databases."""
    try:
        from sqlalchemy import text, inspect
        inspector = inspect(target_engine)
        if "forwarders" in inspector.get_table_names():
            cols = {c["name"] for c in inspector.get_columns("forwarders")}
            with target_engine.begin() as conn:
                if "instance_id" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN instance_id VARCHAR(64)"))
                if "revoked_at" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN revoked_at DATETIME"))
                if "last_error" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN last_error VARCHAR(256)"))
                if "enrolled_at" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN enrolled_at DATETIME"))
                if "last_authenticated_at" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN last_authenticated_at DATETIME"))
                if "last_event_indexed_at" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN last_event_indexed_at DATETIME"))
                if "credential_rotated_at" not in cols:
                    conn.execute(text("ALTER TABLE forwarders ADD COLUMN credential_rotated_at DATETIME"))
        if "audit_entries" in inspector.get_table_names():
            with target_engine.begin() as conn:
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_org_seq ON audit_entries (org_id, chain_seq DESC, timestamp DESC)"))
    except Exception as exc:
        print(f"[CyberShark DB] Schema column check note: {exc}")


def get_db():
    """FastAPI dependency for yielding database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
