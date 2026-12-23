"""DNS providers supported by the installed lego binary (``lego dnshelp``).

Asked from lego itself instead of a hard-coded list, so it always matches its version.
"""

import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from typing import NamedTuple

from certsilo.lego.runner import build_env

TIMEOUT_SECONDS = 10
# "manual" waits for someone to press Enter in a terminal; it cannot work in the worker.
EXCLUDED = {"manual"}

_CODES_RE = re.compile(r"^Supported DNS providers:\s*\n\s*(.+)$", re.MULTILINE)
_NAME_RE = re.compile(r"^Configuration for (.+)\.\s*$", re.MULTILINE)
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


def parse_provider(code: str, text: str) -> LegoProvider:
    """Parse ``lego dnshelp -c <code>``. lego does not say which credentials are required."""
    name = _NAME_RE.search(text)
    sections: dict[str, list[EnvVar]] = {"Credentials:": [], "Additional Configuration:": []}
    current: list[EnvVar] | None = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            current = sections.get(line.strip())
        elif current is not None and (match := _VAR_RE.match(line)):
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
