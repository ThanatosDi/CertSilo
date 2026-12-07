"""Maps ``secret_managers.type`` to its backend class.

Instances are not configured here: their credentials come from the DB (Web UI).
"""

from collections.abc import Mapping
from typing import Any

from certsilo.secrets.base import BackendUnavailable, ExternalSecretBackend

_BACKENDS: dict[str, type[ExternalSecretBackend]] = {}


def register[T: type[ExternalSecretBackend]](cls: T) -> T:
    if cls.type in _BACKENDS:
        raise ValueError(f"secret backend {cls.type!r} already registered")
    _BACKENDS[cls.type] = cls
    return cls


def get_backend_class(type_: str) -> type[ExternalSecretBackend]:
    _load_providers()
    try:
        return _BACKENDS[type_]
    except KeyError:
        raise ValueError(f"unknown secret backend type {type_!r}") from None


def all_backend_classes() -> list[type[ExternalSecretBackend]]:
    _load_providers()
    return list(_BACKENDS.values())


def build_backend(type_: str, credentials: Mapping[str, Any]) -> ExternalSecretBackend:
    cls = get_backend_class(type_)
    if not cls.is_available():
        raise BackendUnavailable(f"{cls.display_name} support is not installed")
    return cls.from_dict(credentials)


def _load_providers() -> None:
    # Importing the package registers every provider module.
    import certsilo.secrets.providers  # noqa: F401
