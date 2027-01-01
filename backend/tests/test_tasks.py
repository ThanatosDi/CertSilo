import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from certsilo import migrate
from certsilo.config import Settings
from certsilo.lego.providers import EnvVar, LegoProvider
from certsilo.lego.runner import IssuedCertificate, LegoResult
from certsilo.models import AcmeAccount, AuditLog, Base, Certificate, CertificateStatus, DnsProvider
from certsilo.worker import tasks
from certsilo.worker.lock import _lock_key

SETTINGS = Settings(encryption_key="x" * 16, lego_path=Path("/data/lego"))
NOT_AFTER = datetime(2030, 1, 1, tzinfo=UTC)


@pytest.fixture
def db(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(tasks, "SessionLocal", factory)
    monkeypatch.setattr(tasks, "get_settings", lambda: SETTINGS)
    monkeypatch.setattr(tasks, "get_cipher", lambda: None)
    monkeypatch.setattr(tasks, "resolve_dns_env", lambda *_: {"CF_DNS_API_TOKEN": "tok"})
    cloudflare = LegoProvider("cloudflare", "Cloudflare", (EnvVar("CF_DNS_API_TOKEN", ""),))
    monkeypatch.setattr("certsilo.lego.providers.list_providers", lambda _bin: (cloudflare,))
    yield factory
    engine.dispose()


def _add(db, name="example.com", dns=True, **values) -> uuid.UUID:
    with db() as s:
        account = AcmeAccount(id=uuid.uuid4(), email="ops@example.com", server="zerossl")
        provider = DnsProvider(id=uuid.uuid4(), name=name, lego_provider="cloudflare", fields={})
        s.add_all([account, provider])
        s.flush()
        cert = Certificate(
            id=uuid.uuid4(),
            name=name,
            domains=[name],
            key_type="EC384",
            acme_account_id=account.id,
            dns_provider_id=provider.id if dns else None,
            **values,
        )
        s.add(cert)
        s.commit()
        return cert.id


@pytest.mark.parametrize(
    ("result", "status", "error"),
    [
        (LegoResult(0, "", ""), "passed", None),
        (LegoResult(1, "", "no such zone"), "failed", "no such zone"),
    ],
)
def test_dry_run_uses_staging_and_leaves_certificate_alone(db, monkeypatch, result, status, error):
    calls = []

    def _run(settings, req, dns_env, eab_hmac=None):
        assert settings.lego_path.is_dir()
        calls.append((settings.lego_path, req, dns_env, eab_hmac))
        return result

    monkeypatch.setattr(tasks, "run_lego", _run)
    cert_id = _add(db, status=CertificateStatus.VALID)
    tasks.dry_run_certificate(str(cert_id))

    [(path, req, dns_env, eab)] = calls
    assert (req.server, req.eab_kid, eab) == ("letsencrypt-staging", None, None)
    assert dns_env == {"CF_DNS_API_TOKEN": "tok"}
    assert path != SETTINGS.lego_path and not path.exists()  # temporary, removed
    with db() as s:
        cert = s.get(Certificate, cert_id)
        assert (cert.status, cert.last_run_at, cert.not_after) == ("valid", None, None)
        assert (cert.dry_run_status, cert.dry_run_error) == (status, error)
        log = s.query(AuditLog).one()
        assert (log.action, log.success) == ("certificate.dry_run", error is None)


def test_internal_ca_never_reaches_lego(db, monkeypatch):
    """Accounts stored before the API checked them."""

    def _unreachable(*_args, **_kwargs):
        raise AssertionError("must not run")

    monkeypatch.setattr(tasks, "run_lego", _unreachable)
    cert_id = _add(db, status=CertificateStatus.PENDING)
    with db() as s:
        s.query(AcmeAccount).one().server = "https://169.254.169.254/directory"
        s.commit()
    assert tasks.obtain_certificate(str(cert_id)) == "failed"
    with db() as s:
        error = s.get(Certificate, cert_id).last_error
        assert error.startswith("ACME server:") and "internal address" in error


def test_tasks_fail_cleanly_without_dns_provider(db):
    cert_id = _add(db, dns=False, status=CertificateStatus.PENDING)
    assert tasks.dry_run_certificate(str(cert_id)) == "failed"
    assert tasks.obtain_certificate(str(cert_id)) == "failed"
    with db() as s:
        cert = s.get(Certificate, cert_id)
        assert "deleted" in cert.last_error and "deleted" in cert.dry_run_error


@pytest.mark.parametrize(
    ("lego_provider", "env"), [("exec", "EXEC_PATH"), ("cloudflare", "LEGO_PRE_HOOK")]
)
def test_disallowed_stored_provider_never_reaches_lego(db, monkeypatch, lego_provider, env):
    """Rows written before the API checked them (or directly in the DB)."""

    def _unreachable(*_args, **_kwargs):
        raise AssertionError("must not run")

    monkeypatch.setattr(tasks, "run_lego", _unreachable)
    monkeypatch.setattr(tasks, "resolve_dns_env", _unreachable)
    cert_id = _add(db, status=CertificateStatus.PENDING)
    with db() as s:
        provider = s.get(Certificate, cert_id).dns_provider
        provider.lego_provider, provider.fields = lego_provider, {env: {"ciphertext": "x"}}
        s.commit()
    assert tasks.obtain_certificate(str(cert_id)) == "failed"
    assert tasks.dry_run_certificate(str(cert_id)) == "failed"
    with db() as s:
        cert = s.get(Certificate, cert_id)
        assert cert.last_error.startswith("DNS provider:")
        assert cert.dry_run_error.startswith("DNS provider:")


def test_scan_skips_drafts_and_certificates_without_provider(db, monkeypatch):
    queued = []
    monkeypatch.setattr(tasks.obtain_certificate, "delay", queued.append)
    _add(db, "draft.example.com", status=CertificateStatus.DRAFT)
    _add(db, "revoked.example.com", status=CertificateStatus.REVOKED)
    _add(db, "orphan.example.com", dns=False, status=CertificateStatus.FAILED)
    _add(
        db,
        "fresh.example.com",
        status=CertificateStatus.VALID,
        not_after=datetime.now(UTC) + timedelta(days=80),
    )
    due = _add(
        db,
        "due.example.com",
        status=CertificateStatus.VALID,
        not_after=datetime.now(UTC) + timedelta(days=5),
    )
    tasks.scan_renewals()
    assert queued == [str(due)]


@pytest.mark.parametrize("task", ["obtain_certificate", "dry_run_certificate"])
def test_certificate_deleted_while_lego_runs(db, monkeypatch, tmp_path, task):
    settings = SETTINGS.model_copy(update={"lego_path": tmp_path})
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    cert_id = _add(db, status=CertificateStatus.VALID)

    def _run(run_settings, req, *_):
        directory = run_settings.lego_path / req.account_id / "certificates"
        directory.mkdir(parents=True)
        (directory / f"{req.cert_name}.key").touch()
        with db() as s:
            s.delete(s.get(Certificate, cert_id))
            s.commit()
        return LegoResult(0, "", "")

    monkeypatch.setattr(tasks, "run_lego", _run)
    assert getattr(tasks, task)(str(cert_id)) == "missing"
    assert list(tmp_path.rglob("*.key")) == []


@pytest.mark.parametrize(("days", "kept"), [(180, ["new", "audit.purge"]), (0, ["old", "new"])])
def test_purge_audit_logs(db, monkeypatch, days, kept):
    settings = SETTINGS.model_copy(update={"audit_retention_days": days})
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    now = datetime.now(UTC)
    with db() as s:
        for action, age in (("old", 181), ("new", 179)):
            created = now - timedelta(days=age)
            s.add(AuditLog(actor="system", action=action, detail={}, created_at=created))
        s.commit()

    tasks.purge_audit_logs()
    tasks.purge_audit_logs()  # nothing left to delete: no further audit row
    with db() as s:
        rows = s.query(AuditLog).order_by(AuditLog.created_at).all()
        assert [r.action for r in rows] == kept
        if days:
            assert rows[-1].detail == {"deleted": 1, "retention_days": 180}


def test_skipped_while_already_being_issued(db, monkeypatch):
    @contextmanager
    def _taken(_engine, certificate_id):
        assert certificate_id == cert_id
        yield False

    def _unreachable(*_args, **_kwargs):
        raise AssertionError("must not run")

    monkeypatch.setattr(tasks, "issuance_lock", _taken)
    monkeypatch.setattr(tasks, "run_lego", _unreachable)
    cert_id = _add(db, status=CertificateStatus.PENDING)
    assert tasks.obtain_certificate(str(cert_id), force=True) == "skipped"
    with db() as s:
        cert = s.get(Certificate, cert_id)
        assert (cert.status, cert.last_run_at, cert.last_error) == ("pending", None, None)
        assert s.query(AuditLog).count() == 0


def test_lock_key():
    for _ in range(100):
        key = _lock_key(uuid.uuid4())
        assert -(2**63) <= key < 2**63
        assert key != migrate._LOCK_KEY
    # The version digit differs, so no UUIDv4 can ever collide with the migration lock.
    assert migrate._LOCK_KEY.to_bytes(8)[6] >> 4 != 4


@pytest.mark.parametrize("ok", [True, False])
def test_previous_account_files_removed_only_after_success(db, monkeypatch, tmp_path, ok):
    settings = SETTINGS.model_copy(update={"lego_path": tmp_path})
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    issued = IssuedCertificate("ab" * 32, NOT_AFTER - timedelta(days=90), NOT_AFTER)
    monkeypatch.setattr(tasks, "read_certificate", lambda _file: issued)
    cert_id = _add(db, status=CertificateStatus.PENDING)
    for account in ("previous", "other"):
        (tmp_path / account / "certificates").mkdir(parents=True)
    old_key = tmp_path / "previous" / "certificates" / "example.com.key"
    other_key = tmp_path / "other" / "certificates" / "example.com.tw.key"
    old_key.touch()
    other_key.touch()

    def _run(_settings, req, *_):
        assert old_key.exists()
        directory = tmp_path / req.account_id / "certificates"
        directory.mkdir(parents=True)
        if ok:
            (directory / "example.com.key").touch()
        return LegoResult(0 if ok else 1, "", "")

    monkeypatch.setattr(tasks, "run_lego", _run)
    assert tasks.obtain_certificate(str(cert_id)) == ("ok" if ok else "failed")
    assert old_key.exists() is not ok
    assert other_key.exists()
    assert len(list(tmp_path.rglob("example.com.key"))) == 1


def test_new_certificate_is_recognised_by_its_fingerprint(db, monkeypatch):
    fingerprints = iter(["aa" * 32, "aa" * 32, "bb" * 32])
    monkeypatch.setattr(tasks, "run_lego", lambda *_: LegoResult(0, "", ""))
    monkeypatch.setattr(
        tasks,
        "read_certificate",  # reissued on the same day: not_after may be the same
        lambda _file: IssuedCertificate(next(fingerprints), NOT_AFTER, NOT_AFTER),
    )
    notified = []
    monkeypatch.setattr(tasks, "_notify", lambda _s, event, _id: notified.append(event))
    cert_id = _add(db, status=CertificateStatus.PENDING)

    seen = []
    for _ in range(3):
        assert tasks.obtain_certificate(str(cert_id)) == "ok"
        with db() as s:
            cert = s.get(Certificate, cert_id)
            seen.append((cert.fingerprint, cert.issued_at))
    assert seen[0] == seen[1]  # the renewal was not due yet
    assert seen[2][0] == "bb" * 32 and seen[2][1] > seen[1][1]
    assert notified == [tasks.Event.CERTIFICATE_ISSUED] * 2


@pytest.mark.parametrize(
    ("stored", "forced"),
    [
        ('{"keyType": "EC384"}', False),
        ('{"keyType": "RSA2048"}', True),
        ("{}", False),
        ("[]", False),
        ("{broken", False),
        (None, False),
    ],
)
def test_changed_key_type_forces_renewal(db, monkeypatch, tmp_path, stored, forced):
    settings = SETTINGS.model_copy(update={"lego_path": tmp_path})
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    cert_id = _add(db, status=CertificateStatus.PENDING)
    with db() as s:
        directory = tmp_path / str(s.get(Certificate, cert_id).acme_account_id) / "certificates"
    directory.mkdir(parents=True)
    if stored is not None:
        (directory / "example.com.json").write_text(stored)
    calls = []
    monkeypatch.setattr(
        tasks, "run_lego", lambda _s, req, *_: calls.append(req) or LegoResult(1, "", "x")
    )
    tasks.obtain_certificate(str(cert_id))
    assert [req.renew_force for req in calls] == [forced]


def test_queued_task_does_not_reissue_a_revoked_certificate(db, monkeypatch):
    def _unreachable(*_args, **_kwargs):
        raise AssertionError("must not run")

    monkeypatch.setattr(tasks, "run_lego", _unreachable)
    cert_id = _add(db, status=CertificateStatus.REVOKED)
    assert tasks.obtain_certificate(str(cert_id), force=True) == "skipped"
    with db() as s:
        assert s.get(Certificate, cert_id).status == "revoked"
