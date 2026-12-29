"""System overview: versions of the runtime and the external binaries."""

import os
import platform
import re
import shutil
import subprocess
import tempfile
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from fastapi import APIRouter

from certsilo.api.deps import SettingsDep
from certsilo.schemas import AppVersion, SystemComponent, SystemOverview
from certsilo.secrets.registry import all_backend_classes

router = APIRouter(prefix="/system", tags=["system"])

VERSION_TIMEOUT_SECONDS = 5
_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.+-]+)?")


def _read_version(path: str) -> str | None:
    """First version number printed by ``<path> --version``; None if it cannot run."""
    # Env from scratch: CERTSILO_* (incl. the encryption key) must not reach the child.
    # Throwaway HOME, so a CLI that creates config files leaves nothing behind.
    with tempfile.TemporaryDirectory(prefix="certsilo-version-") as home:
        try:
            proc = subprocess.run(
                [path, "--version"],
                env={
                    "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                    "HOME": home,
                    "PROTON_PASS_SESSION_DIR": home,
                    "PROTON_PASS_KEY_PROVIDER": "fs",
                },
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=VERSION_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired):  # e.g. built for another architecture
            return None
    match = _VERSION_RE.search(proc.stdout) if proc.returncode == 0 else None
    return match.group(0) if match else None


def _binary(id_: str, name: str, command: str) -> SystemComponent:
    # which() only finds executable files; a file without +x is an error, not "missing".
    path = shutil.which(command)
    if path is None:
        exists = Path(command).is_absolute() and Path(command).exists()
        return SystemComponent(
            id=id_, name=name, status="error" if exists else "missing", version=None
        )
    found = _read_version(path)
    return SystemComponent(id=id_, name=name, status="ok" if found else "error", version=found)


def _package(id_: str, name: str, distribution: str) -> SystemComponent:
    try:
        return SystemComponent(id=id_, name=name, status="ok", version=version(distribution))
    except PackageNotFoundError:
        return SystemComponent(id=id_, name=name, status="missing", version=None)


@router.get("/version", response_model=AppVersion)
def get_app_version(settings: SettingsDep):
    """Separate from the overview, which is slow: it runs every binary."""
    try:
        return AppVersion(version=settings.version_file.read_text().strip() or None)
    except OSError:
        return AppVersion(version=None)


@router.get("", response_model=SystemOverview)
def get_system_overview(settings: SettingsDep):
    return SystemOverview(
        components=[
            SystemComponent(
                id="python", name="Python", status="ok", version=platform.python_version()
            ),
            _binary("uv", "uv", "uv"),
            _binary("lego", "lego", settings.lego_bin),
            _binary("pass_cli", "Proton Pass CLI", str(settings.proton_pass_bin)),
            _package("apprise", "Apprise", "apprise"),
            *(
                _package(cls.type, cls.display_name, cls.distribution)
                for cls in all_backend_classes()
                if cls.distribution
            ),
        ]
    )
