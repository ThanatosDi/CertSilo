import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from certsilo.api.deps import CipherDep, SessionDep
from certsilo.models import Certificate, DnsProvider, SecretManager
from certsilo.schemas import DnsProviderCreate, DnsProviderOut
from certsilo.secrets import fernet
from certsilo.secrets.base import InvalidSecretRef, SecretBackendError
from certsilo.secrets.resolver import DNS_TABLE, backend_for

router = APIRouter(prefix="/dns-providers", tags=["dns-providers"])


@router.get("", response_model=list[DnsProviderOut])
def list_providers(session: SessionDep):
    rows = session.scalars(select(DnsProvider).order_by(DnsProvider.name)).all()
    return [DnsProviderOut.from_model(r) for r in rows]


@router.post("", response_model=DnsProviderOut, status_code=status.HTTP_201_CREATED)
def create_provider(body: DnsProviderCreate, session: SessionDep, cipher: CipherDep):
    provider_id = uuid.uuid4()

    if body.secret_manager_id is None:
        fields = {
            env: fernet.encrypt_field(cipher, DNS_TABLE, provider_id, env, value)
            for env, value in body.fields.items()
        }
    else:
        manager = session.get(SecretManager, body.secret_manager_id)
        if manager is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown secret manager")
        try:
            backend = backend_for(cipher, manager)
            for env, ref in body.fields.items():
                try:
                    backend.validate_ref(ref)
                except InvalidSecretRef as exc:
                    raise HTTPException(
                        status.HTTP_422_UNPROCESSABLE_CONTENT, f"{env}: {exc}"
                    ) from exc
            # Read once to prove the refs resolve; values are discarded.
            backend.resolve_many(body.fields)
        except SecretBackendError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        fields = {env: {"ref": ref} for env, ref in body.fields.items()}

    provider = DnsProvider(
        id=provider_id,
        name=body.name,
        lego_provider=body.lego_provider,
        secret_manager_id=body.secret_manager_id,
        fields=fields,
    )
    session.add(provider)
    session.commit()
    return DnsProviderOut.from_model(provider)


@router.delete("/{provider_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_provider(provider_id: uuid.UUID, session: SessionDep):
    provider = session.get(DnsProvider, provider_id)
    if provider is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DNS provider not found")
    if session.scalar(select(Certificate.id).where(Certificate.dns_provider_id == provider_id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "DNS provider is used by certificates")
    session.delete(provider)
    session.commit()
