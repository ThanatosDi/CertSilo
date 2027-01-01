import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from certsilo import notifications
from certsilo.api.deps import AuditDep, CipherDep, SessionDep
from certsilo.crypto import DecryptionError
from certsilo.general_settings import load_general_settings
from certsilo.models import NotificationChannel
from certsilo.schemas import (
    NotificationChannelCreate,
    NotificationChannelOut,
    NotificationChannelTest,
    NotificationChannelTestOut,
    NotificationChannelUpdate,
)

router = APIRouter(prefix="/notification-channels", tags=["notifications"])


def _service_name(url: str) -> str:
    try:
        return notifications.service_name(url)
    except notifications.InvalidNotificationUrl as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc


def _check_name(session, name: str, own_id: uuid.UUID | None = None) -> None:
    existing = session.scalar(
        select(NotificationChannel.id).where(NotificationChannel.name == name)
    )
    if existing is not None and existing != own_id:
        raise _name_conflict(name)


def _name_conflict(name: str) -> HTTPException:
    return HTTPException(
        status.HTTP_409_CONFLICT, f"a notification channel named {name!r} already exists"
    )


def _commit(session, name: str) -> None:
    """Commit; a request at the same time may have taken the name after ``_check_name``."""
    try:
        session.commit()
    except IntegrityError as exc:  # the name is the only constraint a request can violate
        session.rollback()
        raise _name_conflict(name) from exc


def _get(session, channel_id: uuid.UUID) -> NotificationChannel:
    channel = session.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "notification channel not found")
    return channel


@router.get("", response_model=list[NotificationChannelOut])
def list_channels(session: SessionDep):
    return session.scalars(select(NotificationChannel).order_by(NotificationChannel.name)).all()


@router.post("", response_model=NotificationChannelOut, status_code=status.HTTP_201_CREATED)
def create_channel(
    body: NotificationChannelCreate, session: SessionDep, cipher: CipherDep, audit: AuditDep
):
    _check_name(session, body.name)
    url = body.url.get_secret_value()
    channel_id = uuid.uuid4()
    channel = NotificationChannel(
        id=channel_id,
        name=body.name,
        service=_service_name(url),
        url_ciphertext=notifications.encrypt_url(cipher, channel_id, url),
        events=body.events,
        enabled=body.enabled,
    )
    session.add(channel)
    audit.record(
        "notification_channel.create",
        target_type="notification_channel",
        target_id=channel_id,
        detail={"name": channel.name, "service": channel.service, "events": channel.events},
    )
    _commit(session, body.name)
    return channel


@router.post("/test", response_model=NotificationChannelTestOut)
def test_channel(
    body: NotificationChannelTest, session: SessionDep, cipher: CipherDep, audit: AuditDep
):
    """Send a test message to ``url`` (not stored), or to a stored channel if it is omitted."""
    channel = _get(session, body.channel_id) if body.channel_id else None
    if body.url is not None:
        url = body.url.get_secret_value()
        service = _service_name(url)
    else:
        try:
            url = notifications.decrypt_url(cipher, channel)
        except DecryptionError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "the stored URL cannot be decrypted; enter it again",
            ) from exc
        service = channel.service

    title, message = notifications.test_message(load_general_settings(session))
    session.commit()  # no open transaction while waiting for the service
    error = None
    try:
        notifications.send(url, title, message)
    except (notifications.NotificationError, notifications.InvalidNotificationUrl) as exc:
        error = str(exc)
    if body.url is None:
        # Not through the object: the channel may have been deleted while sending.
        session.execute(
            update(NotificationChannel)
            .where(NotificationChannel.id == channel.id)
            .values(
                last_status=f"error: {error}" if error else "ok", last_sent_at=datetime.now(UTC)
            )
        )
    detail = {"service": service, "saved": body.url is None}
    if channel:
        detail["name"] = channel.name
    if error:
        detail["error"] = error
    audit.record(
        "notification_channel.test",
        target_type="notification_channel",
        target_id=channel.id if channel else None,
        success=error is None,
        detail=detail,
    )
    session.commit()
    return NotificationChannelTestOut(ok=error is None, error=error, service=service)


@router.patch("/{channel_id}", response_model=NotificationChannelOut)
def update_channel(
    channel_id: uuid.UUID,
    body: NotificationChannelUpdate,
    session: SessionDep,
    cipher: CipherDep,
    audit: AuditDep,
):
    channel = _get(session, channel_id)
    name = channel.name
    if body.name is not None:
        name = body.name
        _check_name(session, name, channel_id)
    if body.events is not None:
        channel.events = body.events
    if body.enabled is not None:
        channel.enabled = body.enabled
    if body.url is not None:
        url = body.url.get_secret_value()
        channel.service = _service_name(url)
        channel.url_ciphertext = notifications.encrypt_url(cipher, channel_id, url)
        channel.last_status = channel.last_sent_at = None
    channel.name = name  # last: a query after this would flush it before _commit
    audit.record(
        "notification_channel.update",
        target_type="notification_channel",
        target_id=channel_id,
        detail={
            "name": channel.name,
            "changed": sorted(body.model_dump(exclude_unset=True, exclude_none=True)),
        },
    )
    _commit(session, name)
    return channel


@router.delete("/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_channel(channel_id: uuid.UUID, session: SessionDep, audit: AuditDep):
    channel = _get(session, channel_id)
    session.delete(channel)
    audit.record(
        "notification_channel.delete",
        target_type="notification_channel",
        target_id=channel_id,
        detail={"name": channel.name, "service": channel.service},
    )
    session.commit()
