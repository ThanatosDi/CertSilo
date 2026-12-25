"""General settings of the whole installation, edited in the Web UI.

Stored as one ``system_settings`` row. All times are stored in UTC; ``timezone``
and ``time_format`` only change how they are shown.
"""

from datetime import tzinfo
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, available_timezones

from pydantic import AfterValidator, BaseModel
from sqlalchemy.orm import Session

from certsilo.models import SystemSetting

KEY = "general"


def _known_timezone(name: str) -> str:
    if name not in available_timezones():
        raise ValueError("unknown time zone")
    return name


class GeneralSettings(BaseModel):
    language: Literal["zh-TW", "en"] = "zh-TW"
    # IANA name. None: the Web UI uses the time zone of the browser, notifications use UTC.
    timezone: Annotated[str, AfterValidator(_known_timezone)] | None = None

    time_format: Literal["12h", "24h"] = "12h"

    @property
    def tzinfo(self) -> tzinfo:
        return ZoneInfo(self.timezone or "UTC")


def load_general_settings(session: Session) -> GeneralSettings:
    row = session.get(SystemSetting, KEY)
    return GeneralSettings.model_validate(row.value) if row else GeneralSettings()


def store_general_settings(session: Session, value: GeneralSettings) -> None:
    session.merge(SystemSetting(key=KEY, value=value.model_dump()))
