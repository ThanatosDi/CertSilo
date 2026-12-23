from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from certsilo.api.deps import SessionDep
from certsilo.models import AuditLog
from certsilo.schemas import AuditLogPage

router = APIRouter(prefix="/audit-logs", tags=["audit-logs"])


@router.get("", response_model=AuditLogPage)
def list_audit_logs(
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    action: Annotated[
        str | None, Query(description="exact action, or a prefix ending in '.' (e.g. auth.)")
    ] = None,
    actor: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    success: bool | None = None,
):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(
            AuditLog.action.startswith(action, autoescape=True)
            if action.endswith(".")
            else AuditLog.action == action
        )
    if actor:
        stmt = stmt.where(AuditLog.actor == actor.strip().lower())
    if target_type:
        stmt = stmt.where(AuditLog.target_type == target_type)
    if target_id:
        stmt = stmt.where(AuditLog.target_id == target_id)
    if success is not None:
        stmt = stmt.where(AuditLog.success.is_(success))

    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = session.scalars(
        stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).offset(offset)
    ).all()
    return AuditLogPage(items=items, total=total)
