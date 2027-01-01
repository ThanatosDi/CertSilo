"""Run the lego v5 CLI as a subprocess.

lego v5: ``lego run`` both obtains and renews (``renew`` was removed). Renewal timing is
computed by lego (ARI / ~1/3 lifetime) unless ``renew_force`` is set.

Secrets (DNS credentials, EAB HMAC) are passed **only via env**, never argv (argv is
visible in ``ps``). The child env is built from scratch so CERTSILO_* (incl. the
encryption key) never reaches lego.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
from base64 import b64encode, urlsafe_b64encode
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from itertools import permutations
from pathlib import Path
from urllib.parse import quote, quote_plus

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from certsilo.config import Settings
from certsilo.url_guard import check_outbound_url

log = logging.getLogger(__name__)

# ``lego run --help``, 5.10. Other values are directory URLs.
CA_SHORTCODES = frozenset(
    (
        "actalis",
        "digicert",
        "freessl",
        "globalsign",
        "googletrust",
        "googletrust-staging",
        "letsencrypt",
        "letsencrypt-staging",
        "litessl",
        "peeringhub",
        "sslcomecc",
        "sslcomrsa",
        "sectigo",
        "sectigoev",
        "sectigoov",
        "zerossl",
    )
)


@dataclass
class LegoRunRequest:
    account_id: str
    email: str
    server: str
    cert_name: str
    domains: list[str]
    dns_provider: str
    key_type: str = "EC384"
    eab_kid: str | None = None
    renew_force: bool = False
    extra_args: list[str] = field(default_factory=list)


@dataclass
class LegoResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def error_summary(self, limit: int = 4000) -> str:
        """lego v5 logs JSON lines to stdout; return its ERROR entries (or the output tail)."""
        errors = []
        for line in (self.stdout + "\n" + self.stderr).splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and entry.get("level") == "ERROR":
                errors.append(str(entry.get("error") or entry.get("msg")))
        text = "\n".join(errors) or (self.stderr.strip() or self.stdout.strip())
        return text[-limit:] or f"lego exited with code {self.returncode}"


def check_ca(settings: Settings, server: str) -> None:
    """Raise ``BlockedUrlError`` if ``server`` is a URL that must not be contacted."""
    if server not in CA_SHORTCODES:
        check_outbound_url(server, settings.outbound_allow_hosts)


def account_path(settings: Settings, account_id: str) -> Path:
    return settings.lego_path / account_id


def certificate_file(settings: Settings, account_id: str, cert_name: str) -> Path:
    return account_path(settings, account_id) / "certificates" / f"{cert_name}.crt"


def protect_directory(settings: Settings) -> None:
    """Private keys: no access for other users. Existing volumes may still have mode 0755."""
    if not settings.lego_path.is_dir():
        return
    try:
        settings.lego_path.chmod(0o700)
    except OSError as exc:
        log.warning("could not restrict the access to %s: %s", settings.lego_path, exc.strerror)


# Everything lego may write for one certificate (cmd/internal/storage in lego 5.10).
_CERTIFICATE_SUFFIXES = (".crt", ".issuer.crt", ".key", ".json", ".pem", ".pfx")


def colliding_names(cert_name: str) -> set[str]:
    """Names of certificates that would share a file with this one, e.g. ``x`` and ``x.issuer``."""
    extras = {
        longer.removesuffix(shorter)
        for longer in _CERTIFICATE_SUFFIXES
        for shorter in _CERTIFICATE_SUFFIXES
        if longer != shorter and longer.endswith(shorter)
    }
    names = {cert_name + extra for extra in extras}
    return names | {cert_name.removesuffix(extra) for extra in extras if cert_name.endswith(extra)}


def remove_certificate_files(settings: Settings, account_id: str, cert_name: str) -> None:
    """Delete a certificate and its private key from disk."""
    # Exact names, not a glob: "example.com.*" would also match "example.com.tw.key".
    directory = account_path(settings, account_id) / "certificates"
    for suffix in _CERTIFICATE_SUFFIXES:
        (directory / f"{cert_name}{suffix}").unlink(missing_ok=True)


def remove_certificate_files_everywhere(
    settings: Settings, cert_name: str, *, except_account: str | None = None
) -> None:
    """Also covers accounts the certificate used before its ACME account was changed."""
    if not settings.lego_path.is_dir():
        return
    for directory in settings.lego_path.iterdir():
        if directory.is_dir() and directory.name != except_account:
            remove_certificate_files(settings, directory.name, cert_name)


def issued_key_type(settings: Settings, account_id: str, cert_name: str) -> str | None:
    """Key type of the certificate on disk; None if there is none or lego did not record it."""
    file = certificate_file(settings, account_id, cert_name).with_name(f"{cert_name}.json")
    try:
        return json.loads(file.read_bytes()).get("keyType")
    except (OSError, ValueError, AttributeError):
        return None


def build_command(settings: Settings, req: LegoRunRequest) -> list[str]:
    cmd = [
        settings.lego_bin,
        "run",
        "--accept-tos",
        "--email", req.email,
        "--server", req.server,
        "--path", str(account_path(settings, req.account_id)),
        "--cert.name", req.cert_name,
        "--key-type", req.key_type,
        "--dns", req.dns_provider,
        "--log.format", "json",
        # Without it, lego keeps the domains of the current certificate that are not listed.
        "--force-cert-domains",
    ]  # fmt: skip
    for domain in req.domains:
        cmd += ["--domains", domain]
    if req.eab_kid:
        cmd += ["--eab", "--eab.kid", req.eab_kid]  # HMAC goes via LEGO_EAB_HMAC env
    if req.renew_force:
        # Someone is waiting for it, so without lego's random delay of up to 8 minutes.
        cmd += ["--renew-force", "--no-random-sleep"]
    cmd += req.extra_args
    return cmd


def build_env(dns_env: dict[str, str], eab_hmac: str | None = None) -> dict[str, str]:
    env = {
        **dns_env,
        # Last, so that a DNS provider field can never replace them.
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if eab_hmac:
        env["LEGO_EAB_HMAC"] = eab_hmac
    return env


def _mask(text: str, secrets: Iterable[str]) -> str:
    """Hide ``secrets``: the output is stored and shown, and errors may repeat a request."""
    secrets = set(secrets)
    # Basic auth: which ones are the user name and the password is not known.
    logins = (f"{user}:{password}" for user, password in permutations(secrets, 2))
    forms = set()
    for secret in (*secrets, *logins):
        raw = secret.encode()
        # As it is, in a URL, in JSON (the log of lego) and in Base64, e.g. for Basic auth.
        forms |= {secret, quote(secret, safe=""), quote_plus(secret), json.dumps(secret)[1:-1]}
        forms |= {json.dumps(secret, ensure_ascii=False)[1:-1]}
        forms |= {f(raw).decode().rstrip("=") for f in (b64encode, urlsafe_b64encode)}
    # Shorter ones would hide ordinary text. The longest first, as one may contain another.
    for form in sorted((f for f in forms if len(f) >= 4), key=len, reverse=True):
        text = text.replace(form, "***")
    return text


def run_lego(
    settings: Settings,
    req: LegoRunRequest,
    dns_env: dict[str, str],
    eab_hmac: str | None = None,
) -> LegoResult:
    account_path(settings, req.account_id).mkdir(parents=True, exist_ok=True, mode=0o700)
    result = _run(
        build_command(settings, req), build_env(dns_env, eab_hmac), settings.lego_timeout_seconds
    )
    secrets = [value for value in (*dns_env.values(), eab_hmac) if value]
    return LegoResult(
        result.returncode, _mask(result.stdout, secrets), _mask(result.stderr, secrets)
    )


def _run(command: list[str], env: dict[str, str], timeout: float) -> LegoResult:
    try:
        proc = subprocess.run(command, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        if isinstance(stdout, bytes):  # on POSIX, despite text=True
            stdout = stdout.decode(errors="replace")
        return LegoResult(-1, stdout, f"lego timed out after {exc.timeout}s")
    return LegoResult(proc.returncode, proc.stdout, proc.stderr)


REVOKE_TIMEOUT_SECONDS = 60


def revoke_with_lego(
    settings: Settings, account_id: str, email: str, server: str, cert_name: str, reason: int
) -> LegoResult:
    """Revoke the certificate on disk at the CA. ``reason`` is an RFC 5280 code.

    Also succeeds if it is revoked already, e.g. when an earlier attempt timed out.
    """
    command = [
        settings.lego_bin,
        "certificates",
        "revoke",
        "--email", email,
        "--server", server,
        "--path", str(account_path(settings, account_id)),
        "--cert.name", cert_name,
        "--reason", str(reason),
        "--keep",  # by default lego archives the files, including the private key
        "--log.format", "json",
    ]  # fmt: skip
    result = _run(command, build_env({}), REVOKE_TIMEOUT_SECONDS)
    output = result.stdout + result.stderr
    if not result.ok and "urn:ietf:params:acme:error:alreadyRevoked" in output:
        return LegoResult(0, result.stdout, result.stderr)
    return result


@dataclass(frozen=True)
class IssuedCertificate:
    fingerprint: str  # SHA-256 of the DER form, lowercase hex
    not_before: datetime
    not_after: datetime


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def read_certificate(cert_file: Path) -> IssuedCertificate:
    # The file has the whole chain; its first certificate is the issued one.
    cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
    return IssuedCertificate(
        fingerprint=fingerprint(cert),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
    )
