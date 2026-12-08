from pathlib import Path

from sqlalchemy import create_engine, inspect, text

from certsilo.migrate import upgrade_db
from certsilo.models import Base


def test_upgrade_db_creates_schema_and_is_idempotent(tmp_path: Path) -> None:
    url = f"sqlite:///{(tmp_path / 'certsilo.db').as_posix()}"

    upgrade_db(url)
    upgrade_db(url)  # second run at head is a no-op

    engine = create_engine(url)
    try:
        tables = set(inspect(engine).get_table_names())
        assert set(Base.metadata.tables) <= tables
        with engine.connect() as conn:
            versions = conn.execute(text("SELECT version_num FROM alembic_version")).all()
        assert len(versions) == 1
    finally:
        engine.dispose()
