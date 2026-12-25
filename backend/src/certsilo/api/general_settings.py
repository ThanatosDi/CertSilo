from fastapi import APIRouter, HTTPException, status
from sqlalchemy.exc import IntegrityError

from certsilo.api.deps import AuditDep, SessionDep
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
    old = load_general_settings(session).model_dump()
    changed = {k: v for k, v in body.model_dump().items() if v != old[k]}
    if not changed:
        return body
    store_general_settings(session, body)
    audit.record("settings.update", target_type="settings", target_id="general", detail=changed)
    try:
        session.commit()
    except IntegrityError as exc:  # two requests stored the first value at the same time
        session.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "the settings were changed at the same time; try again"
        ) from exc
    return body
