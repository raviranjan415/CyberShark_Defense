import os
import pytest

# Isolate pytest completely from production database and event store
# Existing v1 protocol regression fixtures explicitly opt in to legacy bootstrap.
os.environ["CYBERSHARK_ALLOW_LEGACY_ENROLLMENT"]="true"
os.environ["DATABASE_URL"] = "sqlite:///./test_cybershark.db"
os.environ["CYBERSHARK_EVENTS_PATH"] = "./data/test_events.jsonl"
# Tests log in with the documented fixture password; production seeding generates a random one instead.
os.environ["CYBERSHARK_API_RATE_LIMIT_PER_MIN"] = "0"  # suite fires thousands of requests from one client
os.environ["CYBERSHARK_SEED_PASSWORD"] = "@Lpucap1970"
os.environ.setdefault("CYBERSHARK_SECRETS_DIR", "./data/test_secrets")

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


@pytest.fixture(autouse=True)
def _reset_detection_engine_state():
    """The detection engine is a process-wide singleton: without this, dedup cooldowns and sliding
    windows from one test silently suppress alerts in the next (order-dependent failures)."""
    from backend.engine.detection_engine import detection_engine
    detection_engine.reset_state()
    yield
    detection_engine.reset_state()


@pytest.fixture
def mock_accepted_response(monkeypatch):
    """Explicit successful dispatch for offline acceptance tests. No real endpoint is contacted."""
    from unittest.mock import AsyncMock
    from backend.engine import soar_engine as module
    from backend.database.models import ForwarderModel
    with SessionLocal() as db:
        agent = db.query(ForwarderModel).filter_by(org_id="ORG-CYBERSHARK", revoked_at=None).filter(
            ForwarderModel.status != "REVOKED").first()
        assert agent
        agent_id = agent.id
    monkeypatch.setattr(module, "_resolve_target_agent_ids", lambda *a, **k: [agent_id])
    mock = AsyncMock(return_value={"data":{"affected_items":[agent_id],"total_affected_items":1}})
    monkeypatch.setattr(module.wazuh_client, "trigger_active_response",mock,raising=False)
    yield mock
    mock.assert_awaited_once()
