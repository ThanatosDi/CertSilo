from pathlib import Path

import pytest
from kombu.utils.url import parse_url
from pydantic import ValidationError
from sqlalchemy import make_url

from certsilo.config import DatabaseSettings, Settings

KEY = "key-from-the-secret-file"
PASSWORD = 'p@ss:w/o"r\\d%40 #?'


@pytest.fixture
def secrets(tmp_path: Path, monkeypatch) -> Path:
    for name in ("ENCRYPTION_KEY", "DATABASE_URL", "REDIS_URL"):
        monkeypatch.delenv(f"CERTSILO_{name}", raising=False)
    (tmp_path / "certsilo_encryption_key").write_text(f"{KEY}\n")
    (tmp_path / "certsilo_database_password").write_text(PASSWORD)
    (tmp_path / "certsilo_redis_password").write_text(PASSWORD)
    return tmp_path


def test_secret_files(secrets, monkeypatch):
    monkeypatch.setenv("CERTSILO_DATABASE_URL", "postgresql+psycopg://certsilo@db:5432/certsilo")
    monkeypatch.setenv("CERTSILO_REDIS_URL", "redis://redis:6379/0")
    settings = Settings(_secrets_dir=secrets)
    assert settings.encryption_key.get_secret_value() == KEY
    url = make_url(settings.database_url)
    assert (url.username, url.password, url.host, url.database) == (
        "certsilo",
        PASSWORD,
        "db",
        "certsilo",
    )
    # Read the way Celery does it.
    redis = parse_url(settings.redis_url)
    assert (redis["password"], redis["hostname"], redis["port"]) == (PASSWORD, "redis", 6379)
    assert redis["virtual_host"] == "0"
    # Also for the alembic CLI.
    assert DatabaseSettings(_secrets_dir=secrets).database_url == settings.database_url


def test_environment_wins_over_secret_files(secrets, monkeypatch):
    monkeypatch.setenv("CERTSILO_ENCRYPTION_KEY", "key-from-the-environment")
    settings = Settings(_secrets_dir=secrets)
    assert settings.encryption_key.get_secret_value() == "key-from-the-environment"


def test_password_file_replaces_the_one_in_the_url(secrets, monkeypatch):
    monkeypatch.setenv("CERTSILO_DATABASE_URL", "postgresql+psycopg://certsilo:old@db/certsilo")
    settings = Settings(_secrets_dir=secrets)
    assert make_url(settings.database_url).password == PASSWORD


def test_urls_are_unchanged_without_passwords(monkeypatch):
    monkeypatch.setenv("CERTSILO_DATABASE_URL", "postgresql+psycopg://u:p%40ss@db/x")
    monkeypatch.setenv("CERTSILO_REDIS_URL", "redis://:p%40ss@redis:6379/0")
    settings = Settings()
    assert settings.database_url == "postgresql+psycopg://u:p%40ss@db/x"
    assert settings.redis_url == "redis://:p%40ss@redis:6379/0"


@pytest.mark.parametrize("name", ["encryption_key", "database_password", "redis_password"])
def test_empty_secret_file_is_refused(secrets, name):
    (secrets / f"certsilo_{name}").write_text("\n")
    with pytest.raises(ValidationError, match=name):
        Settings(_secrets_dir=secrets)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (" ", None),
        ("127.0.0.1", "127.0.0.1"),
        (" 172.18.0.1 , 10.0.0.0/8 ", "172.18.0.1,10.0.0.0/8"),
        ("::1,fd00::/8", "::1,fd00::/8"),
    ],
)
def test_forwarded_allow_ips(monkeypatch, value, expected):
    monkeypatch.setenv("CERTSILO_FORWARDED_ALLOW_IPS", value)
    assert Settings().forwarded_allow_ips == expected


@pytest.mark.parametrize(
    "value",
    [
        "*",
        "10.0.0.1,*",
        "0.0.0.0/0",
        "::/0",
        "proxy.internal",
        "unix:",
        "10.0.0.1,",
        # uvicorn would silently ignore it because of the host bits.
        "172.18.0.1/16",
    ],
)
def test_unusable_forwarded_allow_ips(monkeypatch, value):
    monkeypatch.setenv("CERTSILO_FORWARDED_ALLOW_IPS", value)
    with pytest.raises(ValidationError, match="forwarded_allow_ips"):
        Settings()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", []),
        ("Step-CA.internal, 127.0.0.1/8,", ["step-ca.internal", "127.0.0.0/8"]),
        ('["192.168.1.20", "fd00::/8"]', ["192.168.1.20/32", "fd00::/8"]),
    ],
)
def test_outbound_allow_hosts(monkeypatch, value, expected):
    monkeypatch.setenv("CERTSILO_OUTBOUND_ALLOW_HOSTS", value)
    assert Settings().outbound_allow_hosts == expected


@pytest.mark.parametrize(
    "value", ["*", "https://ca.internal", "ca.internal:443", "[broken", "[1]", '{"a": 1}']
)
def test_unusable_outbound_allow_hosts(monkeypatch, value):
    monkeypatch.setenv("CERTSILO_OUTBOUND_ALLOW_HOSTS", value)
    with pytest.raises(ValidationError, match="outbound_allow_hosts"):
        Settings()
