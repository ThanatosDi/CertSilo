import uuid
from collections.abc import Collection

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select, update

from certsilo.api.deps import AuditDep, CipherDep, CurrentUser, SessionDep, SettingsDep
from certsilo.lego import providers as lego_providers
from certsilo.models import Certificate, DnsProvider, Role, SecretManager
from certsilo.schemas import DnsProviderCreate, DnsProviderOut, DnsProviderUpdate, LegoProviderOut
from certsilo.secrets import fernet
from certsilo.secrets.base import InvalidSecretRef, SecretBackendError
from certsilo.secrets.resolver import DNS_TABLE, backend_for

router = APIRouter(prefix="/dns-providers", tags=["dns-providers"])


def _check_name(session: SessionDep, name: str, own_id: uuid.UUID | None = None) -> None:
    existing = session.scalar(select(DnsProvider.id).where(DnsProvider.name == name))
    if existing is not None and existing != own_id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"a DNS provider named {name!r} already exists"
        )


def _check_config(settings: SettingsDep, code: str, env_names: Collection[str]) -> None:
    try:
        lego_providers.check_config(settings.lego_bin, code, env_names)
    except lego_providers.InvalidProviderConfig as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    except lego_providers.ProviderListError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


def _stored_fields(
    cipher: CipherDep,
    provider_id: uuid.UUID,
    manager: SecretManager | None,
    values: dict[str, str],
) -> dict[str, dict[str, str]]:
    """Encrypt values (no manager), or check refs and read them once (external manager)."""
    if manager is None:
        return {
            env: fernet.encrypt_field(cipher, DNS_TABLE, provider_id, env, value)
            for env, value in values.items()
        }
    if not values:
        return {}
    try:
        backend = backend_for(cipher, manager)
        for env, ref in values.items():
            try:
                backend.validate_ref(ref)
            except InvalidSecretRef as exc:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{env}: {exc}") from exc
        # Read once to prove the refs resolve; values are discarded.
        backend.resolve_many(values)
    except SecretBackendError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    return {env: {"ref": ref} for env, ref in values.items()}


@router.get("", response_model=list[DnsProviderOut])
def list_providers(session: SessionDep, user: CurrentUser):
    """Only administrators see the refs: they show how the secret manager is organised."""
    rows = session.scalars(select(DnsProvider).order_by(DnsProvider.name)).all()
    show_refs = Role(user.role).includes(Role.ADMIN)
    return [DnsProviderOut.from_model(r, show_refs=show_refs) for r in rows]


@router.get("/types", response_model=list[LegoProviderOut])
def list_lego_providers(settings: SettingsDep):
    """DNS providers the installed lego supports, with their environment variables."""
    try:
        return lego_providers.list_providers(settings.lego_bin)
    except lego_providers.ProviderListError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@router.post("", response_model=DnsProviderOut, status_code=status.HTTP_201_CREATED)
def create_provider(
    body: DnsProviderCreate,
    session: SessionDep,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    _check_name(session, body.name)
    _check_config(settings, body.lego_provider, body.fields)
    provider_id = uuid.uuid4()
    manager = None
    if body.secret_manager_id is not None:
        manager = session.get(SecretManager, body.secret_manager_id)
        if manager is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown secret manager")
    fields = _stored_fields(cipher, provider_id, manager, body.fields)

    provider = DnsProvider(
        id=provider_id,
        name=body.name,
        lego_provider=body.lego_provider,
        secret_manager_id=body.secret_manager_id,
        fields=fields,
    )
    session.add(provider)
    audit.record(
        "dns_provider.create",
        target_type="dns_provider",
        target_id=provider_id,
        detail={
            "name": body.name,
            "lego_provider": body.lego_provider,
            "secret_manager_id": str(body.secret_manager_id) if body.secret_manager_id else None,
            # Env var names only, never values.
            "fields": sorted(body.fields),
        },
    )
    session.commit()
    return DnsProviderOut.from_model(provider)


@router.patch("/{provider_id}", response_model=DnsProviderOut)
def update_provider(
    provider_id: uuid.UUID,
    body: DnsProviderUpdate,
    session: SessionDep,
    cipher: CipherDep,
    settings: SettingsDep,
    audit: AuditDep,
):
    provider = session.get(DnsProvider, provider_id)
    if provider is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DNS provider not found")
    _check_name(session, body.name, provider_id)
    _check_config(settings, provider.lego_provider, body.fields)

    old = provider.fields
    missing = sorted(env for env, v in body.fields.items() if v is None and env not in old)
    if missing:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"value required: {', '.join(missing)}"
        )
    # The form sends unchanged refs along. They are not read again: otherwise not even the name
    # could be changed while the secret manager is unreachable.
    changed = {
        env: v
        for env, v in body.fields.items()
        if v is not None and (env not in old or old[env].get("ref") != v)
    }
    # Stored values are write-only. Without this, pointing e.g. CLOUDFLARE_BASE_URL at another
    # host while keeping the token would reveal it. Refs are not secret, so not needed there.
    if provider.secret_manager_id is None and (moved := lego_providers.redirecting(changed)):
        kept = lego_providers.holds_credentials(set(body.fields) - set(changed))
        if kept:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"changing {', '.join(moved)} requires entering these again: {', '.join(kept)}",
            )
    stored = _stored_fields(cipher, provider_id, provider.secret_manager, changed)
    audit.record(
        "dns_provider.update",
        target_type="dns_provider",
        target_id=provider_id,
        detail={
            "name": body.name,
            "previous_name": provider.name,
            # Env var names only, never values.
            "changed_fields": sorted(changed),
            "removed_fields": sorted(set(old) - set(body.fields)),
        },
    )
    provider.name = body.name
    provider.fields = {env: stored.get(env) or old[env] for env in body.fields}
    session.commit()
    return DnsProviderOut.from_model(provider)


@router.delete("/{provider_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_provider(provider_id: uuid.UUID, session: SessionDep, audit: AuditDep):
    provider = session.get(DnsProvider, provider_id)
    if provider is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DNS provider not found")
    # Certificates that use it stay, but can no longer be renewed (the UI warns first).
    used_by = Certificate.dns_provider_id == provider_id
    affected = session.scalars(select(Certificate.name).where(used_by)).all()
    session.execute(update(Certificate).where(used_by).values(dns_provider_id=None))
    session.delete(provider)
    audit.record(
        "dns_provider.delete",
        target_type="dns_provider",
        target_id=provider_id,
        detail={
            "name": provider.name,
            "lego_provider": provider.lego_provider,
            "certificates": sorted(affected),
        },
    )
    session.commit()
