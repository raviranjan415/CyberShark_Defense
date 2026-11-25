import os
import pytest

# Isolate pytest completely from production database and event store
os.environ["DATABASE_URL"] = "sqlite:///./test_cybershark.db"
os.environ["CYBERSHARK_EVENTS_PATH"] = "./data/test_events.jsonl"

for _tmp in ("test_cybershark.db", "./data/test_events.jsonl"):
    if os.path.exists(_tmp):
        try:
            os.remove(_tmp)
        except OSError:
            pass

from backend.config import settings
from backend.database.session import engine, Base, SessionLocal, ensure_schema_columns
from backend.database.seed_data import seed_database


@pytest.fixture(scope="session", autouse=True)
def setup_test_database():
    # Use test mode only during initial fixture seeding so production tests still see ENVIRONMENT='production'
    prev_env = settings.ENVIRONMENT
    settings.ENVIRONMENT = "test"
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns(engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
        settings.ENVIRONMENT = prev_env
    yield
