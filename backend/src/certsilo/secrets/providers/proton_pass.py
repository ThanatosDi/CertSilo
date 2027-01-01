"""Proton Pass via ``pass-cli`` and a personal access token (PAT).

Long-term access comes from the PAT, not from a kept session: the PAT is stored
encrypted (like every manager credential) and each batch runs a full, private
session cycle, the same model Dockhand uses:

    login (PAT via env) -> item view ... -> logout --force -> rm session dir

- The session dir is a fresh 0700 temp dir (HOME / XDG_CONFIG_HOME /
  PROTON_PASS_SESSION_DIR all point to it), so no session or key material
  outlives the call and different PATs never share state.
- ``PROTON_PASS_KEY_PROVIDER=fs``: containers have no system keyring.
- pass-cli keeps one session per user server-side, so cycles are serialized
  with a file lock (per container).
- ``item view pass://vault/item/field`` prints the bare value plus a newline.
- A login that cannot reach Proton is tried again; other failures (e.g. an invalid
  PAT) are not.
- pass-cli stderr may contain item names or values, so only known causes are
  repeated in error messages. Other login failures are logged without the PAT:
  no item has been read at that point.

Docs: https://protonpass.github.io/pass-cli/commands/personal-access-token
      https://protonpass.github.io/pass-cli/commands/contents/secret-references
"""

import fcntl
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from pydantic import BaseModel, SecretStr, field_validator

from certsilo.config import get_settings
from certsilo.secrets.base import (
    SEE_LOG,
    BackendUnavailable,
    ExternalSecretBackend,
    InvalidSecretRef,
    SecretBackendError,
    SecretResolveError,
    log_failure,
)
from certsilo.secrets.registry import register

log = logging.getLogger(__name__)

LOGIN_TIMEOUT_SECONDS = 30
COMMAND_TIMEOUT_SECONDS = 30
LOGOUT_TIMEOUT_SECONDS = 10
# Waits before trying a login again.
LOGIN_RETRY_DELAYS = (2, 5)
# For all attempts and waits together, also the wait for the lock: a user may be waiting, and
# reverse proxies often give up after 60 seconds. A retry gets what is left, and is skipped if
# that is too short. The first attempt always gets its full time.
LOGIN_TOTAL_SECONDS = 50
LOGIN_MIN_ATTEMPT_SECONDS = 5

# pass-cli parses the PAT as ``pst_<64 chars>::<base64url key>``.
_TOKEN_RE = re.compile(r"^pst_[^\s:]{64}::[A-Za-z0-9_-]+\Z")

# Causes pass-cli prints on stderr that are safe to show (no item names/values).
_KNOWN_CAUSES = (
    "This personal access token is invalid, expired or has been deleted.",
    "Invalid personal access token token format. Expected format: pst_<token>::<key>",
    "Already authenticated",
)

# How pass-cli reports that it did not reach Proton: connection lost or timed out; DNS, connect
# or proxy failure.
_CONNECTION_ERRORS = ("error during transmission", "failed to connect to host")

_CHILD_ENV_PASSTHROUGH = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


class ProtonPassCredentials(BaseModel):
    personal_access_token: SecretStr
    """From ``pass-cli pat create``; grant it viewer access to the needed vault/items."""

    @field_validator("personal_access_token")
    @classmethod
    def _check_format(cls, v: SecretStr) -> SecretStr:
        if not _TOKEN_RE.match(v.get_secret_value()):
            raise ValueError("expected format pst_<64 chars>::<key>; copy the whole token")
        return v


class ProtonUnreachable(SecretBackendError):
    """No answer from Proton; trying again may help."""


def _failure_reason(stderr: str) -> str | None:
    return next((c for c in _KNOWN_CAUSES if c in stderr), None)


@register
class ProtonPassBackend(ExternalSecretBackend):
    type = "proton_pass"
    display_name = "Proton Pass"
    ref_example = "pass://Infra/Cloudflare/api_token"
    Credentials = ProtonPassCredentials

    @staticmethod
    def _bin() -> Path | None:
        """The mounted pass-cli (``CERTSILO_PROTON_PASS_BIN``), if usable."""
        path = Path(get_settings().proton_pass_bin)
        return path if path.is_file() and os.access(path, os.X_OK) else None

    @classmethod
    def is_available(cls) -> bool:
        return cls._bin() is not None

    # -- session plumbing -------------------------------------------------

    def _env(self, session_dir: Path, *, with_token: bool = False) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(session_dir),
            "XDG_CONFIG_HOME": str(session_dir),
            "PROTON_PASS_SESSION_DIR": str(session_dir),
            "PROTON_PASS_KEY_PROVIDER": os.environ.get("PROTON_PASS_KEY_PROVIDER", "fs"),
        }
        env.update({k: os.environ[k] for k in _CHILD_ENV_PASSTHROUGH if k in os.environ})
        if with_token:
            env["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] = (
                self.credentials.personal_access_token.get_secret_value()
            )
        return env

    def _run(
        self, session_dir: Path, args: list[str], *, timeout: float, with_token: bool = False
    ) -> str:
        bin_ = self._bin()
        if bin_ is None:
            raise BackendUnavailable(
                f"pass-cli not found or not executable at {get_settings().proton_pass_bin} "
                "(mount it and/or set CERTSILO_PROTON_PASS_BIN)"
            )
        try:
            proc = subprocess.run(
                [bin_, *args],
                env=self._env(session_dir, with_token=with_token),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProtonUnreachable(f"pass-cli {args[0]} timed out after {timeout:.0f}s") from exc
        if proc.returncode != 0:
            reason = _failure_reason(proc.stderr)
            error = SecretBackendError
            if reason is None:
                reason = f"exit code {proc.returncode}"
                if any(text in proc.stderr for text in _CONNECTION_ERRORS):
                    reason, error = "could not connect to Proton", ProtonUnreachable
                if with_token:
                    token = self.credentials.personal_access_token.get_secret_value()
                    what = f"pass-cli {args[0]} failed, exit code {proc.returncode}"
                    log_failure(what, proc.stderr, [token, *token.split("::")])
                    reason += f" {SEE_LOG}"
            raise error(f"pass-cli {args[0]} failed: {reason}")
        return proc.stdout

    def _login(self, root: Path, deadline: float) -> Path:
        """Return the directory of a new session. The caller deletes it."""
        timeout = LOGIN_TIMEOUT_SECONDS
        delays = iter(LOGIN_RETRY_DELAYS)
        while True:
            # A new one for each attempt: a failed login leaves files behind.
            session_dir = Path(tempfile.mkdtemp(prefix="session-", dir=root))
            try:
                self._run(session_dir, ["login"], timeout=timeout, with_token=True)
                return session_dir
            except BaseException as exc:
                shutil.rmtree(session_dir, ignore_errors=True)
                delay = next(delays, None) if isinstance(exc, ProtonUnreachable) else None
                if delay is None:
                    raise
                timeout = min(LOGIN_TIMEOUT_SECONDS, deadline - time.monotonic() - delay)
                if timeout < LOGIN_MIN_ATTEMPT_SECONDS:
                    raise
            log.warning("could not reach Proton; trying to log in again in %d s", delay)
            time.sleep(delay)

    @contextmanager
    def _session(self) -> Iterator[Path]:
        """Login -> yield session dir -> logout, serialized and fully cleaned up."""
        root = get_settings().proton_pass_home
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        deadline = time.monotonic() + LOGIN_TOTAL_SECONDS
        with open(root / ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            session_dir = self._login(root, deadline)
            try:
                try:
                    yield session_dir
                finally:
                    # Best effort; the local state is removed below anyway.
                    with suppress(SecretBackendError):
                        self._run(
                            session_dir, ["logout", "--force"], timeout=LOGOUT_TIMEOUT_SECONDS
                        )
            finally:
                shutil.rmtree(session_dir, ignore_errors=True)

    # -- backend API ------------------------------------------------------

    def validate_ref(self, ref: str) -> None:
        if not ref.startswith("pass://"):
            raise InvalidSecretRef(f"expected format {self.ref_example}")
        parts = ref[len("pass://") :].split("?", 1)[0].split("/")
        if len(parts) != 3 or not all(parts):
            raise InvalidSecretRef(f"expected format {self.ref_example} (vault/item/field)")

    def resolve(self, ref: str) -> str:
        return self.resolve_many({"value": ref})["value"]

    def resolve_many(self, refs):
        for ref in refs.values():
            self.validate_ref(ref)
        out = {}
        with self._session() as session_dir:
            for name, ref in refs.items():
                try:
                    value = self._run(
                        session_dir, ["item", "view", ref], timeout=COMMAND_TIMEOUT_SECONDS
                    )
                except SecretBackendError as exc:
                    raise SecretResolveError(f"{name}: {exc}") from exc
                out[name] = value.removesuffix("\n").removesuffix("\r")
        return out

    def health_check(self) -> None:
        with self._session() as session_dir:
            self._run(session_dir, ["info"], timeout=COMMAND_TIMEOUT_SECONDS)
