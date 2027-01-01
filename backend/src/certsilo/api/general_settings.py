from fastapi import APIRouter, HTTPException, status
from sqlalchemy.exc import IntegrityError

from certsilo.api.deps import AuditDep, SessionDep
from certsilo.auth import delete_sessions_older_than
from certsilo.general_settings import (
    GeneralSettings,
    load_general_settings,
    store_general_settings,
)

router = APIRouter(prefix="/settings/general", tags=["settings"])


@router.get("", response_model=GeneralSettings)
def get_general_settings(session: SessionDep):
    return load_general_settings(session)


@router.put("", response_model=GeneralSettings)
def update_general_settings(body: GeneralSettings, session: SessionDep, audit: AuditDep):
    """Fields left out are not changed: a page loaded before an upgrade does not know new ones."""
    old = load_general_settings(session)
    sent = body.model_dump(exclude_unset=True)
    changed = {k: v for k, v in sent.items() if v != getattr(old, k)}
    if not changed:
        return old
    new = old.model_copy(update=changed)
    store_general_settings(session, new)
    if "session_max_days" in changed:
        # Now, not on their next use: a higher value must not bring back sessions that ended.
        delete_sessions_older_than(session, min(old.session_max_days, new.session_max_days))
    audit.record("settings.update", target_type="settings", target_id="general", detail=changed)
    try:
        session.commit()
    except IntegrityError as exc:  # two requests stored the first value at the same time
        session.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "the settings were changed at the same time; try again"
        ) from exc
    return new
