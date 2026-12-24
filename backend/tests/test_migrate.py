from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from certsilo.migrate import MIGRATIONS_DIR, upgrade_db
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


def test_alembic_cli_accepts_url_encoded_password(monkeypatch, capsys) -> None:
    """env.py must not trip over "%" and must not need the encryption key."""
    monkeypatch.delenv("CERTSILO_ENCRYPTION_KEY")
    monkeypatch.setenv("CERTSILO_DATABASE_URL", "postgresql+psycopg://u:p%40ss@db.invalid/x")
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    command.upgrade(cfg, "head", sql=True)  # offline: prints SQL, no connection
    assert "CREATE TABLE audit_logs" in capsys.readouterr().out
