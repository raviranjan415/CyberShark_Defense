from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from backend.config import settings

# For SQLite, ensure check_same_thread is False for multi-threaded FastAPI handlers and set generous busy timeout
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False, "timeout": 30}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True
)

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
    except Exception as exc:
        print(f"[CyberShark DB] Schema column check note: {exc}")


def get_db():
    """FastAPI dependency for yielding database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
