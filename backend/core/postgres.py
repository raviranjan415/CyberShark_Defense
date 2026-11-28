"""
CyberShark Core PostgreSQL / SQLAlchemy Interface.
Reuses the authoritative `backend.database.session` engine and provides
explicit connectivity and schema readiness checks.
"""

import logging
from typing import Any, Dict
from sqlalchemy import text

from backend.config import settings
from backend.database.session import engine, SessionLocal, Base, ensure_schema_columns

logger = logging.getLogger("cybershark.postgres")


def postgres_health_check() -> Dict[str, Any]:
    """Verify relational database connectivity with an explicit SELECT 1 probe."""
    dialect = "postgresql" if settings.DATABASE_URL.startswith("postgresql") else "sqlite"
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "connected": True,
            "dialect": dialect,
            "status": "healthy",
        }
    except Exception as exc:
        logger.warning("Database health check failed (%s): %s", dialect, exc)
        return {
            "connected": False,
            "dialect": dialect,
            "status": "error",
            "error": str(exc),
        }


__all__ = ["engine", "SessionLocal", "Base", "ensure_schema_columns", "postgres_health_check"]
