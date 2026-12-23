import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, status
from pydantic import ValidationError
from sqlalchemy import select

from certsilo.api.deps import AuditDep, CipherDep, SessionDep
from certsilo.models import DnsProvider, SecretManager
from certsilo.schemas import (
    SecretManagerCreate,
    SecretManagerOut,
    SecretManagerType,
    SecretManagerUpdate,
)
from certsilo.secrets.base import SecretBackendError
from certsilo.secrets.registry import all_backend_classes, get_backend_class
from certsilo.secrets.resolver import backend_for, encrypt_credentials

router = APIRouter(prefix="/secret-managers", tags=["secret-managers"])


def _validated_credentials(type_: str, credentials: dict) -> dict:
    try:
        cls = get_backend_class(type_)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    try:
        model = cls.Credentials.model_validate(credentials)
    except ValidationError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, exc.errors(include_input=False)
        ) from exc
    # Unwrap SecretStr so the encrypted JSON holds real values.
    return {k: (v.get_secret_value() if hasattr(v, "get_secret_value") else v) for k, v in model}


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
    creds = _validated_credentials(body.type, body.credentials)
    manager_id = uuid.uuid4()
    manager = SecretManager(
        id=manager_id,
        name=body.name,
        type=body.type,
        credentials_ciphertext=encrypt_credentials(cipher, manager_id, creds),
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
        manager.name = body.name
    if body.enabled is not None:
        manager.enabled = body.enabled
    if body.credentials is not None:
        creds = _validated_credentials(manager.type, body.credentials)
        manager.credentials_ciphertext = encrypt_credentials(cipher, manager.id, creds)
        manager.last_status = None
    audit.record(
        "secret_manager.update",
        target_type="secret_manager",
        target_id=manager.id,
        # Which fields changed; credentials are reported as replaced, never their values.
        detail={
            "name": manager.name,
            "changed": sorted(body.model_dump(exclude_unset=True, exclude_none=True)),
        },
    )
    session.commit()
    return manager


@router.post("/{manager_id}/test", response_model=SecretManagerOut)
def test_manager(manager_id: uuid.UUID, session: SessionDep, cipher: CipherDep, audit: AuditDep):
    manager = _get(session, manager_id)
    try:
        backend_for(cipher, manager).health_check()
        manager.last_status = "ok"
    except SecretBackendError as exc:
        manager.last_status = f"error: {exc}"
    manager.last_checked_at = datetime.now(UTC)
    audit.record(
        "secret_manager.test",
        target_type="secret_manager",
        target_id=manager.id,
        success=manager.last_status == "ok",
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
