import hashlib
import ssl
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from certsilo.config import Settings
from certsilo.issued import record_missing_fingerprints
from certsilo.lego.runner import certificate_file, read_certificate
from certsilo.models import AcmeAccount, Base, Certificate, CertificateStatus

START = datetime(2026, 12, 1, tzinfo=UTC)
END = START + timedelta(days=90)
OLD = datetime(2026, 1, 1)


def _pem(name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(START)
        .not_valid_after(END)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _sha256(pem: str) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def test_read_certificate_uses_the_first_of_the_chain(tmp_path):
    leaf, issuer = _pem("example.com"), _pem("Issuer")
    file = tmp_path / "example.com.crt"
    file.write_text(leaf + issuer)
    issued = read_certificate(file)
    assert issued.fingerprint == _sha256(leaf)
    assert (issued.not_before, issued.not_after) == (START, END)


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def test_record_missing_fingerprints(session, tmp_path, caplog):
    settings = Settings(encryption_key="x" * 16, lego_path=tmp_path)
    accounts = [
        AcmeAccount(id=uuid.uuid4(), email=f"{n}@example.com", server="zerossl") for n in "ab"
    ]
    session.add_all(accounts)
    session.flush()

    def add(name, content, *, account=accounts[0], **values):
        values = {"status": CertificateStatus.VALID, "not_after": END, **values}
        session.add(
            Certificate(
                name=name,
                domains=[name],
                acme_account_id=accounts[0].id,
                updated_at=OLD,
                **values,
            )
        )
        if content is not None:
            file = certificate_file(settings, str(account.id), name)
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content)

    pems = {name: _pem(name) for name in ("current", "moved", "revoked", "known")}
    add("broken", "not a certificate")  # the others are still handled
    add("current", pems["current"])
    # The ACME account was changed, and the reissue has not succeeded.
    add("moved", pems["moved"], account=accounts[1], status=CertificateStatus.FAILED)
    add("missing", None)
    add("never issued", None, not_after=None, status=CertificateStatus.PENDING)
    add("revoked", pems["revoked"], status=CertificateStatus.REVOKED)
    add("known", pems["known"], fingerprint="ab" * 32)
    session.commit()

    record_missing_fingerprints(session, settings)
    session.expire_all()
    rows = {cert.name: cert for cert in session.query(Certificate)}
    assert {name: cert.fingerprint for name, cert in rows.items() if cert.fingerprint} == {
        "current": _sha256(pems["current"]),
        "moved": _sha256(pems["moved"]),
        "known": "ab" * 32,
    }
    assert rows["current"].issued_at.replace(tzinfo=UTC) == START
    assert {cert.updated_at for cert in rows.values()} == {OLD}
    assert "'missing'" in caplog.text and "'broken'" in caplog.text
    assert "never issued" not in caplog.text
