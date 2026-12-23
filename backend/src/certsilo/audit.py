"""Audit log helper.

Rows are added to the caller's session and committed together with the change they
describe, so a rolled-back change leaves no audit row. ``detail`` must never contain
secret values (credentials, DNS keys, passwords, tokens).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from certsilo.models import AuditLog, User

SYSTEM = "system"
CLI = "cli"


@dataclass
class Auditor:
    session: Session
    actor: User | None = None
    actor_name: str = SYSTEM
    ip: str | None = None

    def record(
        self,
        action: str,
        *,
        target_type: str | None = None,
        target_id: uuid.UUID | str | None = None,
        success: bool = True,
        detail: dict[str, Any] | None = None,
        actor_name: str | None = None,
    ) -> AuditLog:
        row = AuditLog(
            actor_id=self.actor.id if self.actor else None,
            actor=actor_name or (self.actor.username if self.actor else self.actor_name),
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            success=success,
            ip=self.ip,
            detail=detail or {},
        )
        self.session.add(row)
        return row
