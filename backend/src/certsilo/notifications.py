"""Send notifications through Apprise (https://github.com/caronc/apprise).

A channel is one Apprise URL, e.g. ``discord://<id>/<token>``. The URL contains the
credentials, so it is stored encrypted and never returned by the API or written to logs.
"""

import base64
import logging
import re
from enum import StrEnum
from urllib.parse import quote, unquote

import apprise

from certsilo.crypto import Cipher, context_for
from certsilo.models import Certificate, NotificationChannel

TABLE = "notification_channels"
SEND_TIMEOUT_SECONDS = 30
MAX_ERROR_LENGTH = 500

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


def certificate_message(event: Event, cert: Certificate) -> tuple[str, str]:
    lines = [f"憑證：{cert.name}", f"網域：{', '.join(cert.domains)}"]
    if cert.not_after:
        lines.append(f"到期日：{cert.not_after:%Y-%m-%d}（UTC）")
    if event == Event.CERTIFICATE_FAILED:
        lines.append(f"原因：{(cert.last_error or '不明')[:MAX_ERROR_LENGTH]}")
        return f"[CertSilo] 憑證簽發 / 續期失敗：{cert.name}", "\n".join(lines)
    return f"[CertSilo] 憑證已簽發 / 續期：{cert.name}", "\n".join(lines)
