import pytest
from backend.database.session import engine, Base, SessionLocal
from backend.database.seed_data import seed_database
from backend.database.models import SOARActionModel

@pytest.fixture(scope="session", autouse=True)
def setup_test_database():
    # Ensure tables are created
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield
