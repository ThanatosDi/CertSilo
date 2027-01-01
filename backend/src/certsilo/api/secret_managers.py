import uuid
from datetime import UTC, datetime
from typing import get_args

from fastapi import APIRouter, HTTPException, status
from pydantic import SecretStr, ValidationError
from sqlalchemy import select

from certsilo.api.deps import AuditDep, CipherDep, SessionDep
from certsilo.crypto import DecryptionError
from certsilo.models import DnsProvider, SecretManager
from certsilo.schemas import (
    SecretManagerCreate,
    SecretManagerOut,
    SecretManagerTest,
    SecretManagerTestOut,
    SecretManagerType,
    SecretManagerUpdate,
)
from certsilo.secrets.base import SecretBackendError
from certsilo.secrets.registry import all_backend_classes, build_backend, get_backend_class
from certsilo.secrets.resolver import backend_for, decrypt_credentials, encrypt_credentials

router = APIRouter(prefix="/secret-managers", tags=["secret-managers"])


def _validated_credentials(type_: str, credentials: dict) -> dict:
    try:
        cls = get_backend_class(type_)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    try:
        model = cls.Credentials.model_validate(credentials)
    except ValidationError as exc:
        # The context may hold the exception object, which is not JSON serializable.
        errors = exc.errors(include_input=False, include_context=False, include_url=False)
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            [{**e, "loc": ("credentials", *e["loc"])} for e in errors],
        ) from exc
    # Unwrap SecretStr so the encrypted JSON holds real values.
    return {k: (v.get_secret_value() if hasattr(v, "get_secret_value") else v) for k, v in model}


def _with_stored_settings(cipher, manager: SecretManager, credentials: dict) -> dict:
    """Fill in omitted non-secret settings (e.g. server URLs) from the stored ones.

    Secrets are never filled in: with a new URL they could be sent to another host.
    """
    try:
        fields = get_backend_class(manager.type).Credentials.model_fields
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    omitted = sorted(
        name
        for name, field in fields.items()
        # Also ``SecretStr | None``.
        if SecretStr not in (field.annotation, *get_args(field.annotation))
        and name not in credentials
    )
    if not omitted:
        return credentials
    try:
        stored = decrypt_credentials(cipher, manager)
    except DecryptionError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"stored settings cannot be decrypted; enter these as well: {', '.join(omitted)}",
        ) from exc
    return {**{name: stored[name] for name in omitted if name in stored}, **credentials}


def _check_name(session, name: str, own_id: uuid.UUID | None = None) -> None:
    existing = session.scalar(select(SecretManager.id).where(SecretManager.name == name))
    if existing is not None and existing != own_id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"a secret manager named {name!r} already exists"
        )


def _get(session, manager_id: uuid.UUID) -> SecretManager:
    manager = session.get(SecretManager, manager_id)
    if manager is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "secret manager not found")
    return manager


@router.get("/types", response_model=list[SecretManagerType])
def list_types():
    return [
        SecretManagerType(
            type=cls.type,
            display_name=cls.display_name,
            ref_example=cls.ref_example,
            available=cls.is_available(),
            credentials_schema=cls.Credentials.model_json_schema(),
        )
        for cls in all_backend_classes()
    ]


@router.get("", response_model=list[SecretManagerOut])
def list_managers(session: SessionDep):
    return session.scalars(select(SecretManager).order_by(SecretManager.name)).all()


@router.post("", response_model=SecretManagerOut, status_code=status.HTTP_201_CREATED)
def create_manager(
    body: SecretManagerCreate, session: SessionDep, cipher: CipherDep, audit: AuditDep
):
    _check_name(session, body.name)
    creds = _validated_credentials(body.type, body.credentials)
    manager_id = uuid.uuid4()
    manager = SecretManager(
        id=manager_id,
        name=body.name,
        type=body.type,
        credentials_ciphertext=encrypt_credentials(cipher, manager_id, creds),
        expires_on=body.expires_on,
    )
    session.add(manager)
    audit.record(
        "secret_manager.create",
        target_type="secret_manager",
        target_id=manager_id,
        detail={"name": body.name, "type": body.type},
    )
    session.commit()
    return manager


def _record_status(manager: SecretManager, error: str | None) -> None:
    manager.last_status = f"error: {error}" if error else "ok"
    manager.last_checked_at = datetime.now(UTC)


@router.post("/test", response_model=SecretManagerTestOut)
def test_credentials(
    body: SecretManagerTest, session: SessionDep, cipher: CipherDep, audit: AuditDep
):
    """Try credentials from the create / edit form without storing them."""
    manager = _get(session, body.manager_id) if body.manager_id else None
    if manager and manager.type != body.type:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "type cannot be changed")
    use_stored = manager is not None and not body.credentials
    if use_stored:
        try:
            creds = decrypt_credentials(cipher, manager)
        except DecryptionError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "stored credentials cannot be decrypted; enter them again",
            ) from exc
    elif manager:
        merged = _with_stored_settings(cipher, manager, body.credentials)
        creds = _validated_credentials(body.type, merged)
    else:
        creds = _validated_credentials(body.type, body.credentials)

    error = None
    try:
        build_backend(body.type, creds).health_check()
    except SecretBackendError as exc:
        error = str(exc)
    if use_stored:
        _record_status(manager, error)
    detail = {"type": body.type, "status": f"error: {error}" if error else "ok"}
    if manager:
        detail["name"] = manager.name
    audit.record(
        "secret_manager.test",
        target_type="secret_manager",
        target_id=manager.id if manager else None,
        success=error is None,
        # saved: whether the tested credentials are the stored ones.
        detail={**detail, "saved": use_stored},
    )
    session.commit()
    connects = get_backend_class(body.type).health_check_connects
    return SecretManagerTestOut(ok=error is None, error=error, connected=connects)


@router.patch("/{manager_id}", response_model=SecretManagerOut)
def update_manager(
    manager_id: uuid.UUID,
    body: SecretManagerUpdate,
    session: SessionDep,
    cipher: CipherDep,
    audit: AuditDep,
):
    manager = _get(session, manager_id)
    if body.name is not None:
        _check_name(session, body.name, manager_id)
        manager.name = body.name
    if body.enabled is not None:
        manager.enabled = body.enabled
    if body.credentials is not None:
        creds = _validated_credentials(
            manager.type, _with_stored_settings(cipher, manager, body.credentials)
        )
        manager.credentials_ciphertext = encrypt_credentials(cipher, manager.id, creds)
        manager.last_status = None
        manager.last_checked_at = None
    changed = set(body.model_dump(exclude_unset=True, exclude_none=True))
    changed.discard("expires_on")
    # Without a new date, that of the replaced credentials is removed.
    date_given = "expires_on" in body.model_fields_set or body.credentials is not None
    if date_given and manager.expires_on != body.expires_on:
        changed.add("expires_on")
        manager.expires_on = body.expires_on
        manager.expiry_notified_days = None
    audit.record(
        "secret_manager.update",
        target_type="secret_manager",
        target_id=manager.id,
        # Which fields changed; credentials are reported as replaced, never their values.
        detail={"name": manager.name, "changed": sorted(changed)},
    )
    session.commit()
    return manager


@router.post("/{manager_id}/test", response_model=SecretManagerOut)
def test_manager(manager_id: uuid.UUID, session: SessionDep, cipher: CipherDep, audit: AuditDep):
    manager = _get(session, manager_id)
    error = None
    try:
        backend_for(cipher, manager).health_check()
    except SecretBackendError as exc:
        error = str(exc)
    _record_status(manager, error)
    audit.record(
        "secret_manager.test",
        target_type="secret_manager",
        target_id=manager.id,
        success=error is None,
        detail={"name": manager.name, "status": manager.last_status},
    )
    session.commit()
    return manager


@router.delete("/{manager_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_manager(manager_id: uuid.UUID, session: SessionDep, audit: AuditDep):
    manager = _get(session, manager_id)
    in_use = session.scalar(
        select(DnsProvider.id).where(DnsProvider.secret_manager_id == manager.id).limit(1)
    )
    if in_use:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "secret manager is used by DNS providers; disable it instead"
        )
    session.delete(manager)
    audit.record(
        "secret_manager.delete",
        target_type="secret_manager",
        target_id=manager_id,
        detail={"name": manager.name, "type": manager.type},
    )
    session.commit()
