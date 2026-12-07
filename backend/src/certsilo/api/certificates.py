import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from certsilo.api.deps import CipherDep, SessionDep
from certsilo.crypto import context_for
from certsilo.models import AcmeAccount, Certificate
from certsilo.schemas import AcmeAccountCreate, AcmeAccountOut, CertificateCreate, CertificateOut
from certsilo.worker.tasks import obtain_certificate

router = APIRouter(tags=["certificates"])


@router.get("/acme-accounts", response_model=list[AcmeAccountOut])
def list_accounts(session: SessionDep):
    return session.scalars(select(AcmeAccount).order_by(AcmeAccount.email)).all()


@router.post("/acme-accounts", response_model=AcmeAccountOut, status_code=201)
def create_account(body: AcmeAccountCreate, session: SessionDep, cipher: CipherDep):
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
    session.commit()
    return account


@router.get("/certificates", response_model=list[CertificateOut])
def list_certificates(session: SessionDep):
    return session.scalars(select(Certificate).order_by(Certificate.name)).all()


@router.post("/certificates", response_model=CertificateOut, status_code=201)
def create_certificate(body: CertificateCreate, session: SessionDep):
    cert = Certificate(**body.model_dump())
    session.add(cert)
    session.commit()
    obtain_certificate.delay(str(cert.id))
    return cert


@router.post("/certificates/{cert_id}/renew", status_code=status.HTTP_202_ACCEPTED)
def renew_certificate(cert_id: uuid.UUID, session: SessionDep, force: bool = False):
    if session.get(Certificate, cert_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "certificate not found")
    task = obtain_certificate.delay(str(cert_id), force=force)
    return {"task_id": task.id}
