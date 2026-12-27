"""Send notifications through Apprise (https://github.com/caronc/apprise).

A channel is one Apprise URL, e.g. ``discord://<id>/<token>``. The URL contains the
credentials, so it is stored encrypted and never returned by the API or written to logs.
"""

import base64
import logging
import re
from datetime import date
from enum import StrEnum
from urllib.parse import quote, unquote

import apprise

from certsilo.crypto import Cipher, context_for
from certsilo.general_settings import GeneralSettings
from certsilo.models import Certificate, NotificationChannel, SecretManager

TABLE = "notification_channels"
SEND_TIMEOUT_SECONDS = 30
MAX_ERROR_LENGTH = 500
# A reminder is sent this many days before credentials expire, and on the day itself.
EXPIRY_REMINDER_DAYS = (14, 7, 1, 0)

_TEXTS = {
    "zh-TW": {
        "failed": "憑證簽發 / 續期失敗：{name}",
        "issued": "憑證已簽發 / 續期：{name}",
        "name": "憑證：{name}",
        "domains": "網域：{domains}",
        "expires": "到期日：{date}（{timezone}）",
        "reason": "原因：{reason}",
        "unknown": "不明",
        "sm_expiring": "Secret Manager 認證即將到期：{name}",
        "sm_expired": "Secret Manager 認證已到期：{name}",
        "sm_name": "Secret Manager：{name}（{type}）",
        "sm_date": "到期日：{date}",
        "sm_days": "剩餘天數：{days}",
        "sm_action": "請更換認證並更新到期日，否則使用它的憑證無法簽發或續期。",
        "test_title": "測試通知",
        "test_body": "收到這則訊息代表通知設定正確。",
    },
    "en": {
        "failed": "Certificate issuance / renewal failed: {name}",
        "issued": "Certificate issued / renewed: {name}",
        "name": "Certificate: {name}",
        "domains": "Domains: {domains}",
        "expires": "Expires: {date} ({timezone})",
        "reason": "Reason: {reason}",
        "unknown": "unknown",
        "sm_expiring": "Secret manager credentials expire soon: {name}",
        "sm_expired": "Secret manager credentials have expired: {name}",
        "sm_name": "Secret manager: {name} ({type})",
        "sm_date": "Expires: {date}",
        "sm_days": "Days left: {days}",
        "sm_action": "Replace the credentials and update the expiry date. Otherwise certificates "
        "that use them cannot be issued or renewed.",
        "test_title": "Test notification",
        "test_body": "If you received this message, the notification settings are correct.",
    },
}

# Several services take ``?template=<path>`` or key files. Without this, a channel could read
# files of this server (ACME account keys, ...) and send them out. http(s) sources still work.
apprise.AttachmentManager().remove("file")
# Reports success although nobody reads the syslog of the container. (rsyslog:// still works.)
apprise.NotificationManager().disable("syslog")

# Apprise logs rejected URLs as they are; ``send`` reports the reason itself, redacted.
_apprise_log = logging.getLogger("apprise")
_apprise_log.addHandler(logging.NullHandler())
_apprise_log.propagate = False


class Event(StrEnum):
    CERTIFICATE_ISSUED = "certificate.issued"
    CERTIFICATE_FAILED = "certificate.failed"
    SECRET_MANAGER_EXPIRING = "secret_manager.expiring"


class InvalidNotificationUrl(Exception):
    pass


class NotificationError(Exception):
    """Sending failed. The message never contains parts of the URL."""


def _instance(url: str) -> apprise.NotifyBase:
    asset = apprise.AppriseAsset(
        app_id="CertSilo",
        app_desc="CertSilo",
        app_url="https://github.com/ThanatosDi/CertSilo",
        service_timeout=SEND_TIMEOUT_SECONDS,
    )
    instance = apprise.Apprise.instantiate(url, asset=asset, suppress_exceptions=True)
    if instance is None:
        # The reason logged by Apprise may repeat the URL or its tokens.
        raise InvalidNotificationUrl("not a valid or supported Apprise URL")
    return instance


def service_name(url: str) -> str:
    """Name of the service, e.g. ``Discord``. Raises ``InvalidNotificationUrl``."""
    return str(_instance(url).service_name)


def _redact(message: str, url: str) -> str:
    """Mask every part of the URL, also percent-encoded, decoded or as a Basic auth value."""
    rest = url.partition("://")[2]
    parts = {url, *re.split(r"[/:@?&=#,]+", rest)}
    parts |= {unquote(part) for part in parts}
    parts |= {quote(part, safe="") for part in parts}
    if "@" in rest:
        userinfo = unquote(rest.rpartition("@")[0])
        parts.add(base64.b64encode(userinfo.encode()).decode())
    for part in sorted(parts, key=len, reverse=True):
        if len(part) < 3:
            continue
        pattern = re.escape(part)
        if len(part) < 6:  # whole words only, or ordinary text would be masked too
            pattern = rf"(?<![A-Za-z0-9]){pattern}(?![A-Za-z0-9])"
        message = re.sub(pattern, "***", message, flags=re.IGNORECASE)
    return message


def send(url: str, title: str, body: str, *, failure: bool = False) -> None:
    kind = apprise.NotifyType.FAILURE if failure else apprise.NotifyType.INFO
    client = apprise.Apprise()
    client.add(_instance(url))
    result = client.notify(title=title, body=body, notify_type=kind)
    if not result:
        # The logs of this call only; several messages can be sent at the same time.
        lines = [entry.message.strip() for entry in result.logs()]
        if any(service.status == apprise.AppriseResultStatus.TIMEOUT for service in result):
            lines.append(f"no answer within {SEND_TIMEOUT_SECONDS} seconds")
        reason = "; ".join(line for line in lines if line) or "no reason given"
        raise NotificationError(_redact(reason, url)[:MAX_ERROR_LENGTH])


def encrypt_url(cipher: Cipher, channel_id: object, url: str) -> str:
    return cipher.encrypt(url, context_for(TABLE, channel_id, "url"))


def decrypt_url(cipher: Cipher, channel: NotificationChannel) -> str:
    return cipher.decrypt(channel.url_ciphertext, context_for(TABLE, channel.id, "url"))


def certificate_message(
    event: Event, cert: Certificate, general: GeneralSettings
) -> tuple[str, str]:
    texts = _TEXTS[general.language]
    lines = [
        texts["name"].format(name=cert.name),
        texts["domains"].format(domains=", ".join(cert.domains)),
    ]
    if cert.not_after:
        date = f"{cert.not_after.astimezone(general.tzinfo):%Y-%m-%d}"
        lines.append(texts["expires"].format(date=date, timezone=general.timezone or "UTC"))
    title = texts["issued"]
    if event == Event.CERTIFICATE_FAILED:
        title = texts["failed"]
        reason = (cert.last_error or texts["unknown"])[:MAX_ERROR_LENGTH]
        lines.append(texts["reason"].format(reason=reason))
    return f"[CertSilo] {title.format(name=cert.name)}", "\n".join(lines)


def expiry_reminder(expires_on: date, today: date) -> int | None:
    """The reminder that applies today, one of ``EXPIRY_REMINDER_DAYS``; None if too early."""
    left = (expires_on - today).days
    return min((days for days in EXPIRY_REMINDER_DAYS if left <= days), default=None)


def expiry_message(
    manager: SecretManager, type_name: str, today: date, general: GeneralSettings
) -> tuple[str, str]:
    texts = _TEXTS[general.language]
    left = (manager.expires_on - today).days
    lines = [
        texts["sm_name"].format(name=manager.name, type=type_name),
        texts["sm_date"].format(date=manager.expires_on.isoformat()),
    ]
    if left >= 0:
        lines.append(texts["sm_days"].format(days=left))
    lines.append(texts["sm_action"])
    title = texts["sm_expiring" if left >= 0 else "sm_expired"]
    return f"[CertSilo] {title.format(name=manager.name)}", "\n".join(lines)


def test_message(general: GeneralSettings) -> tuple[str, str]:
    texts = _TEXTS[general.language]
    return f"[CertSilo] {texts['test_title']}", texts["test_body"]
