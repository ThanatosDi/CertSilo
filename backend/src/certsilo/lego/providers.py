"""DNS providers supported by the installed lego binary (``lego dnshelp``).

Asked from lego itself instead of a hard-coded list, so it always matches its version.
The list is also the allowlist for stored providers (``check_config``): lego takes flags
from ``LEGO_*`` variables, including hooks that run commands, so an arbitrary variable
name would let any logged-in user run programs in the worker.
"""

import re
import subprocess
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from typing import NamedTuple

from certsilo.lego.runner import build_env

TIMEOUT_SECONDS = 10
# "manual" waits for someone to press Enter in a terminal; it cannot work in the worker.
# "exec" runs any program with the worker's privileges, which can read the encryption key.
EXCLUDED = {"manual", "exec"}

_CODES_RE = re.compile(r"^Supported DNS providers:\s*\n\s*(.+)$", re.MULTILINE)
_NAME_RE = re.compile(r"^Configuration for (.+)\.\s*$", re.MULTILINE)
# Variables that make lego read a file of this server, e.g. the private key of an ACME account, or
# write one. A user who may edit DNS providers must not choose that path.
_FILE_VAR_RE = re.compile(
    r"(^|_)(FILE|PATH|DIR|CERT|CACERT|CERTIFICATE|CA_BUNDLE|LOCATION|EDGERC)$"
    r"|^(OS_KEY|KUBECONFIG)$",
    re.IGNORECASE,
)
# Match, but hold the certificate itself (checked in the source of lego 5.10).
_NOT_FILE_VARS = {"REGRU_TLS_CERT"}
# Only real variable names: gcloud also lists "Application Default Credentials".
_VAR_RE = re.compile(r'^\s+- "([A-Za-z_][A-Za-z0-9_]*)":[ \t]*(.*)$')


class EnvVar(NamedTuple):
    name: str
    description: str


class LegoProvider(NamedTuple):
    code: str
    name: str
    credentials: tuple[EnvVar, ...] = ()
    options: tuple[EnvVar, ...] = ()


class ProviderListError(Exception):
    pass


class InvalidProviderConfig(Exception):
    """The provider or one of its variables is not allowed. Contains names, never values."""


def _dnshelp(lego_bin: str, *args: str) -> str:
    try:
        return subprocess.run(
            [lego_bin, "dnshelp", *args],
            env=build_env({}),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=TIMEOUT_SECONDS,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProviderListError(f"cannot run {lego_bin} dnshelp") from exc


def reads_file(name: str) -> bool:
    return name not in _NOT_FILE_VARS and _FILE_VAR_RE.search(name) is not None


def parse_provider(code: str, text: str) -> LegoProvider:
    """Parse ``lego dnshelp -c <code>``. lego does not say which credentials are required."""
    name = _NAME_RE.search(text)
    sections: dict[str, list[EnvVar]] = {"Credentials:": [], "Additional Configuration:": []}
    current: list[EnvVar] | None = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            current = sections.get(line.strip())
        elif (
            current is not None
            and (match := _VAR_RE.match(line))
            and not reads_file(match.group(1))
        ):
            current.append(EnvVar(match.group(1), match.group(2).strip()))
    credentials, options = sections.values()
    return LegoProvider(code, name.group(1) if name else code, tuple(credentials), tuple(options))


# One lego call per provider for its details (~1 s in total), hence the cache.
# Exceptions are not cached, so a failure is retried on the next request.
@lru_cache(maxsize=1)
def list_providers(lego_bin: str) -> tuple[LegoProvider, ...]:
    match = _CODES_RE.search(_dnshelp(lego_bin))
    if match is None:
        raise ProviderListError("unexpected output of lego dnshelp")
    codes = [c for c in re.split(r"[,\s]+", match.group(1).strip()) if c not in EXCLUDED]

    def _provider(code: str) -> LegoProvider:
        return parse_provider(code, _dnshelp(lego_bin, "-c", code))

    with ThreadPoolExecutor(max_workers=4) as pool:
        return tuple(sorted(pool.map(_provider, codes), key=lambda p: p.name.casefold()))


def check_config(lego_bin: str, code: str, env_names: Collection[str]) -> None:
    """Allow only a listed provider and the variables lego documents for it."""
    provider = next((p for p in list_providers(lego_bin) if p.code == code), None)
    if provider is None:
        raise InvalidProviderConfig(f"DNS provider {code!r} is not supported")
    allowed = {var.name for var in (*provider.credentials, *provider.options)}
    if unknown := sorted(set(env_names) - allowed):
        raise InvalidProviderConfig(f"not allowed for {code}: {', '.join(unknown)}")


# Changing these cannot send the other stored values to a different server.
_TUNING_RE = re.compile(r"_(TTL|TIMEOUT|INTERVAL)$")
_SECRET_RE = re.compile(r"(TOKEN|SECRET|PASSWORD|KEY|KEY_ID)$")


def redirecting(env_names: Collection[str]) -> list[str]:
    """Names that may change where credentials are sent (URL, host, region, ...).

    Everything that is not known to be harmless counts, so new variables are covered.
    """
    return sorted(n for n in env_names if not (_TUNING_RE.search(n) or _SECRET_RE.search(n)))


def holds_credentials(env_names: Collection[str]) -> list[str]:
    return sorted(n for n in env_names if not _TUNING_RE.search(n))
