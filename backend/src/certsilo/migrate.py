"""Run Alembic migrations (``upgrade head``) when the API starts.

Uses a programmatic Alembic config instead of ``alembic.ini`` so that env.py does not
call ``logging.config.fileConfig`` and reset uvicorn's loggers.
"""

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

logger = logging.getLogger("uvicorn.error")

# backend/migrations (the project is installed editable, so src/certsilo -> backend/)
MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"

# Arbitrary constant: serialises concurrent upgrades (e.g. uvicorn --workers N).
_LOCK_KEY = 0x6365_7274_7369_6C6F  # "certsilo"


def upgrade_db(database_url: str) -> None:
    if not (MIGRATIONS_DIR / "env.py").is_file():
        raise RuntimeError(f"Alembic migrations not found at {MIGRATIONS_DIR}")

    engine = create_engine(database_url, poolclass=NullPool)
    try:
        with engine.connect() as conn:
            postgres = conn.dialect.name == "postgresql"
            if postgres:
                # Session-level lock: survives the commit below, released explicitly.
                conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _LOCK_KEY})
                conn.commit()
            try:
                cfg = Config()
                cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
                cfg.attributes["connection"] = conn
                logger.info("Running database migrations (alembic upgrade head)")
                command.upgrade(cfg, "head")
                conn.commit()
            finally:
                if postgres:
                    conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK_KEY})
                    conn.commit()
    finally:
        engine.dispose()
