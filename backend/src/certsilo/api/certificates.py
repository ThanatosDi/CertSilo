import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from certsilo.api.deps import AuditDep, CipherDep, SessionDep
from certsilo.crypto import context_for
from certsilo.models import AcmeAccount, Certificate
from certsilo.schemas import AcmeAccountCreate, AcmeAccountOut, CertificateCreate, CertificateOut
from certsilo.worker.tasks import obtain_certificate

router = APIRouter(tags=["certificates"])


@router.get("/acme-accounts", response_model=list[AcmeAccountOut])
def list_accounts(session: SessionDep):
    return session.scalars(select(AcmeAccount).order_by(AcmeAccount.email)).all()


@router.post("/acme-accounts", response_model=AcmeAccountOut, status_code=201)
def create_account(
    body: AcmeAccountCreate, session: SessionDep, cipher: CipherDep, audit: AuditDep
):
    account_id = uuid.uuid4()
    account = AcmeAccount(
        id=account_id,
        email=body.email,
        server=body.server,
        eab_kid=body.eab_kid,
        eab_hmac_ciphertext=cipher.encrypt(
            body.eab_hmac, context_for("acme_accounts", account_id, "eab_hmac")
        )
        if body.eab_hmac
        else None,
    )
    session.add(account)
    audit.record(
        "acme_account.create",
        target_type="acme_account",
        target_id=account_id,
        detail={"email": body.email, "server": body.server, "eab": bool(body.eab_kid)},
    )
    session.commit()
    return account


@router.get("/certificates", response_model=list[CertificateOut])
def list_certificates(session: SessionDep):
    return session.scalars(select(Certificate).order_by(Certificate.name)).all()


@router.post("/certificates", response_model=CertificateOut, status_code=201)
def create_certificate(body: CertificateCreate, session: SessionDep, audit: AuditDep):
    cert = Certificate(id=uuid.uuid4(), **body.model_dump())
    session.add(cert)
    audit.record(
        "certificate.create",
        target_type="certificate",
        target_id=cert.id,
        detail={"name": cert.name, "domains": cert.domains},
    )
    session.commit()
    obtain_certificate.delay(str(cert.id))
    return cert


@router.post("/certificates/{cert_id}/renew", status_code=status.HTTP_202_ACCEPTED)
def renew_certificate(
    cert_id: uuid.UUID, session: SessionDep, audit: AuditDep, force: bool = False
):
    if session.get(Certificate, cert_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "certificate not found")
    task = obtain_certificate.delay(str(cert_id), force=force)
    audit.record(
        "certificate.renew_request",
        target_type="certificate",
        target_id=cert_id,
        detail={"force": force, "task_id": task.id},
    )
    session.commit()
    return {"task_id": task.id}
