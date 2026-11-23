"""
Database schema auto-migrator for SQLite.
Ensures newly added model columns exist in existing SQLite databases without requiring manual drops.
"""

import sqlite3
from backend.database.session import engine, Base
from backend.database.models import *

def auto_migrate_sqlite(db_path: str = "cybershark.db"):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Create any missing tables first
    Base.metadata.create_all(bind=engine)

    # Inspect tables and add missing columns
    for table_name, table in Base.metadata.tables.items():
        cursor.execute(f"PRAGMA table_info({table_name})")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if not existing_cols:
            continue

        for col in table.columns:
            if col.name not in existing_cols:
                # Map SQLAlchemy type to SQLite type
                col_type = "TEXT"
                type_str = str(col.type).upper()
                if "INT" in type_str:
                    col_type = "INTEGER"
                elif "BOOL" in type_str:
                    col_type = "BOOLEAN"
                elif "DATE" in type_str or "TIME" in type_str:
                    col_type = "DATETIME"
                elif "FLOAT" in type_str or "NUMERIC" in type_str:
                    col_type = "REAL"

                default_clause = ""
                if col.default is not None and hasattr(col.default, "arg"):
                    if isinstance(col.default.arg, bool):
                        default_clause = f" DEFAULT {1 if col.default.arg else 0}"
                    elif isinstance(col.default.arg, (int, float)):
                        default_clause = f" DEFAULT {col.default.arg}"
                    elif isinstance(col.default.arg, str):
                        default_clause = f" DEFAULT '{col.default.arg}'"

                sql = f"ALTER TABLE {table_name} ADD COLUMN {col.name} {col_type}{default_clause}"
                print(f"[AutoMigrate] Executing: {sql}")
                try:
                    cursor.execute(sql)
                    conn.commit()
                except Exception as e:
                    print(f"[AutoMigrate] Column {col.name} on {table_name} error: {e}")

    conn.close()

if __name__ == "__main__":
    auto_migrate_sqlite()
