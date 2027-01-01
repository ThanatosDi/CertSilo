"""Interface every external secret manager module implements.

External managers are **read-only**: the user stores the secret in their own vault and
CertSilo only keeps a reference (``ref``) to it. Fernet (local, DB-stored) is not an
external backend; see ``certsilo.secrets.fernet``.

To add a provider: create ``certsilo/secrets/providers/<name>.py``, subclass
``ExternalSecretBackend``, decorate with ``@register`` and import it in
``certsilo/secrets/providers/__init__.py``.
"""

from __future__ import annotations

import importlib.util
import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from typing import Any, ClassVar

from pydantic import BaseModel, ValidationError

log = logging.getLogger(__name__)

SEE_LOG = "(see the container log)"
_MAX_LOGGED = 2000


def log_failure(what: str, reason: str, secrets: Iterable[str]) -> None:
    """Log a reason that is not safe to show to users, without ``secrets`` (the credentials).

    Only for steps whose errors cannot contain a value read from the secret manager.
    """
    for secret in sorted(filter(None, secrets), key=len, reverse=True):
        reason = reason.replace(secret, "<hidden>")
    log.warning("%s: %s", what, reason.strip()[-_MAX_LOGGED:])


def failure(what: str, exc: Exception, secrets: Iterable[str]) -> str:
    """Message for the user with only the type of the error; its text goes to the log."""
    log_failure(what, f"{type(exc).__name__}: {exc}", secrets)
    return f"{what}: {type(exc).__name__} {SEE_LOG}"


class SecretBackendError(Exception):
    """Base error. Messages must never contain secret values."""


class InvalidSecretRef(SecretBackendError):
    pass


class SecretResolveError(SecretBackendError):
    pass


class BackendUnavailable(SecretBackendError):
    """SDK / CLI for this backend is not installed."""


class ExternalSecretBackend(ABC):
    #: Stored in ``secret_managers.type``. Never change once released.
    type: ClassVar[str]
    display_name: ClassVar[str]
    #: Shown as placeholder in the Web UI.
    ref_example: ClassVar[str]
    #: Pydantic model of the connection credentials entered in the Web UI.
    #: Use ``SecretStr`` for secret fields (rendered as password inputs).
    Credentials: ClassVar[type[BaseModel]]
    #: Python modules (``importlib`` names) or executables this backend needs.
    required_modules: ClassVar[tuple[str, ...]] = ()
    # PyPI name of the SDK; its version is shown on the system overview. None: no SDK.
    distribution: ClassVar[str | None] = None
    #: False: ``health_check`` only checks the format, nothing is contacted.
    health_check_connects: ClassVar[bool] = True

    def __init__(self, credentials: BaseModel):
        self.credentials = credentials

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExternalSecretBackend:
        """Raise ``SecretBackendError`` if they are not accepted (any more)."""
        try:
            return cls(cls.Credentials.model_validate(data))
        except ValidationError as exc:
            # Without the input, which may be a secret.
            reasons = (f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
            raise SecretBackendError(f"{cls.display_name}: {'; '.join(reasons)}") from None

    @classmethod
    def is_available(cls) -> bool:
        return all(importlib.util.find_spec(m) is not None for m in cls.required_modules)

    @abstractmethod
    def validate_ref(self, ref: str) -> None:
        """Check the ref *format* only (no network). Raise ``InvalidSecretRef``."""

    @abstractmethod
    def resolve(self, ref: str) -> str:
        """Fetch the secret value. Raise ``SecretResolveError``."""

    def resolve_many(self, refs: Mapping[str, str]) -> dict[str, str]:
        """Resolve ``{name: ref}`` -> ``{name: value}``. Override to batch / login once."""
        return {name: self.resolve(ref) for name, ref in refs.items()}

    @abstractmethod
    def health_check(self) -> None:
        """Verify the credentials work. Raise ``SecretBackendError`` on failure."""
