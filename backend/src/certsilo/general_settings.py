"""General settings of the whole installation, edited in the Web UI.

Stored as one ``system_settings`` row. All times are stored in UTC; ``timezone``
and ``time_format`` only change how they are shown.
"""

import logging
from datetime import tzinfo
from functools import lru_cache
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, available_timezones

from pydantic import AfterValidator, BaseModel, Field, ValidationError
from sqlalchemy.orm import Session

from certsilo.models import SystemSetting

KEY = "general"

log = logging.getLogger(__name__)


@lru_cache
def _timezones() -> frozenset[str]:
    return frozenset(available_timezones())  # reads the time zone directories


def _known_timezone(name: str) -> str:
    if name not in _timezones():
        raise ValueError("unknown time zone")
    return name


class GeneralSettings(BaseModel):
    language: Literal["zh-TW", "en"] = "zh-TW"
    # IANA name. None: the Web UI uses the time zone of the browser, notifications use UTC.
    timezone: Annotated[str, AfterValidator(_known_timezone)] | None = None

    time_format: Literal["12h", "24h"] = "12h"

    # Days after which a login ends, however much it is used. Also applies to existing logins.
    session_max_days: int = Field(default=7, ge=1, le=30)

    @property
    def tzinfo(self) -> tzinfo:
        return ZoneInfo(self.timezone or "UTC")


def load_general_settings(session: Session) -> GeneralSettings:
    """Never fails on a stored value that is no longer valid, e.g. a removed time zone:
    notifications must still be sent and the settings page must open to correct it."""
    row = session.get(SystemSetting, KEY)
    if row is None:
        return GeneralSettings()
    if not isinstance(row.value, dict):  # only after editing the database by hand
        log.warning("invalid general settings, using the defaults")
        return GeneralSettings()
    try:
        return GeneralSettings.model_validate(row.value)
    except ValidationError as exc:
        invalid = {error["loc"][0] for error in exc.errors()}
        log.warning("invalid general settings, using the defaults: %s", sorted(invalid))
        return GeneralSettings.model_validate(
            {k: v for k, v in row.value.items() if k not in invalid}
        )


def store_general_settings(session: Session, value: GeneralSettings) -> None:
    session.merge(SystemSetting(key=KEY, value=value.model_dump()))
