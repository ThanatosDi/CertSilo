import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from certsilo.api.deps import get_auditor, require_user
from certsilo.audit import CLI, Auditor
from certsilo.db import get_session
from certsilo.general_settings import GeneralSettings
from certsilo.main import app
from certsilo.models import AuditLog, Base, Certificate, SystemSetting
from certsilo.notifications import Event, certificate_message
from certsilo.notifications import test_message as build_test_message

API = "/api/settings/general"
DEFAULTS = {"language": "zh-TW", "timezone": None, "time_format": "12h", "session_max_days": 7}


@pytest.fixture
def ctx():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as session:
        app.dependency_overrides.update(
            {
                get_session: lambda: session,
                require_user: lambda: SimpleNamespace(role="admin"),
                get_auditor: lambda: Auditor(session=session, actor_name=CLI),
            }
        )
        yield SimpleNamespace(client=TestClient(app), session=session)
        app.dependency_overrides.clear()


def test_defaults_and_update(ctx):
    assert ctx.client.get(API).json() == DEFAULTS
    for value in (
        {"language": "en", "timezone": "Asia/Taipei", "time_format": "24h", "session_max_days": 30},
        {
            "language": "en",
            "timezone": "Asia/Calcutta",
            "time_format": "24h",
            "session_max_days": 30,
        },  # an old name browsers still report
        {"language": "en", "timezone": None, "time_format": "12h", "session_max_days": 1},
    ):
        assert ctx.client.put(API, json=value).json() == value
        assert ctx.client.get(API).json() == value
    ctx.client.put(API, json=value)  # nothing changed: not recorded
    logs = ctx.session.scalars(select(AuditLog).order_by(AuditLog.created_at)).all()
    assert [log.action for log in logs] == ["settings.update"] * 3
    assert logs[1].detail == {"timezone": "Asia/Calcutta"}


def test_fields_left_out_are_not_changed(ctx):
    stored = {
        "language": "en",
        "timezone": "Asia/Taipei",
        "time_format": "24h",
        "session_max_days": 30,
    }
    ctx.client.put(API, json=stored)
    expected = {**stored, "language": "zh-TW"}
    assert ctx.client.put(API, json={"language": "zh-TW"}).json() == expected
    assert ctx.client.get(API).json() == expected
    assert ctx.client.put(API, json={}).json() == expected
    assert ctx.client.put(API, json={"timezone": None}).json() == {**expected, "timezone": None}


@pytest.mark.parametrize(
    "value",
    [
        {"language": "fr"},
        {"time_format": "13h"},
        {"timezone": "Mars/Base"},
        {"timezone": "../etc/passwd"},
        {"session_max_days": 0},
        {"session_max_days": 31},
        {"session_max_days": 1.5},
        {"session_max_days": None},
    ],
)
def test_rejects_unknown_values(ctx, value):
    assert ctx.client.put(API, json=value).status_code == 422
    assert ctx.client.get(API).json() == DEFAULTS


def test_value_stored_before_a_setting_existed(ctx):
    ctx.session.add(SystemSetting(key="general", value={"language": "en", "timezone": "UTC"}))
    ctx.session.commit()
    expected = {**DEFAULTS, "language": "en", "timezone": "UTC"}
    assert ctx.client.get(API).json() == expected


def test_stored_value_no_longer_valid(ctx):
    value = {
        "language": "en",
        "timezone": "Mars/Base",
        "time_format": "24h",
        "session_max_days": 365,
    }
    ctx.session.add(SystemSetting(key="general", value=value))
    ctx.session.commit()
    expected = {**DEFAULTS, "language": "en", "time_format": "24h"}
    assert ctx.client.get(API).json() == expected
    corrected = {**expected, "timezone": "Asia/Taipei"}
    assert ctx.client.put(API, json=corrected).json() == corrected
    assert ctx.client.get(API).json() == corrected


@pytest.mark.parametrize("value", [[], "en", 1])
def test_stored_value_is_not_an_object(ctx, value):
    ctx.session.add(SystemSetting(key="general", value=value))
    ctx.session.commit()
    assert ctx.client.get(API).json() == DEFAULTS


def test_first_value_stored_twice_at_the_same_time(ctx, monkeypatch):
    def _conflict():
        raise IntegrityError("insert", {}, Exception("duplicate key"))

    monkeypatch.setattr(ctx.session, "commit", _conflict)
    assert ctx.client.put(API, json={"language": "en"}).status_code == 409


def test_requires_login():
    assert TestClient(app).get(API).status_code == 401


def test_notification_language_and_timezone():
    cert = Certificate(
        id=uuid.uuid4(),
        name="example.com",
        domains=["example.com"],
        not_after=datetime(2027, 1, 2, 20, tzinfo=UTC),
    )
    _, body = certificate_message(Event.CERTIFICATE_ISSUED, cert, GeneralSettings())
    assert "到期日：2027-01-02（UTC）" in body
    general = GeneralSettings(language="en", timezone="Asia/Taipei")
    title, body = certificate_message(Event.CERTIFICATE_FAILED, cert, general)
    assert title == "[CertSilo] Certificate issuance / renewal failed: example.com"
    assert "Expires: 2027-01-03 (Asia/Taipei)" in body
    assert body.endswith("Reason: unknown")
    assert build_test_message(general)[0] == "[CertSilo] Test notification"
