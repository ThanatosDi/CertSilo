"""Bring a certificate to a host over SSH, for hosts that cannot reach CertSilo.

The key of a target only starts one program there, ``certsilo-pull receive`` (a forced command in
``authorized_keys``, see docs/deploy.md). It understands two requests:

- ``check``: prints the fingerprint of the certificate that the service uses, or an empty line.
- ``apply``: reads the certificate chain and the private key from stdin, applies them and prints
  the fingerprint.

The host has to prove its identity with the host key that the administrator entered. There is no
"trust on first use". What the host sends is limited in size and never trusted.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

import asyncssh

CONNECT_TIMEOUT_SECONDS = 15
# Includes the reload of the service.
TOTAL_TIMEOUT_SECONDS = 120
_MAX_OUTPUT = 16 * 1024
_MAX_MESSAGE = 300

_HOST_KEY_TYPES = re.compile(r"ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)")
_ANSWER = re.compile(r"([0-9a-f]{64})?\r?\n?")


class SshError(Exception):
    """The message can be shown to administrators."""

    def __init__(self, message: str, reported: str | None = None):
        super().__init__(message)
        self.reported = reported  # what the host said before it failed


@dataclass(frozen=True)
class Host:
    address: str  # an IP address that was already checked, see url_guard
    port: int
    username: str
    host_key: str
    private_key: str = field(repr=False)


@dataclass(frozen=True)
class Result:
    reported: str
    changed: bool


def generate_key() -> tuple[str, str]:
    """Private and public key, in the formats of OpenSSH."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    return key.export_private_key().decode(), key.export_public_key().decode().strip()


def parse_host_key(text: str) -> str:
    """``type base64`` of a public key. Also takes lines of known_hosts and ssh-keyscan."""
    lines = [line for line in text.strip().splitlines() if line.strip() and line[0] != "#"]
    words = lines[0].split() if len(lines) == 1 else []
    # known_hosts starts with the host; not "@revoked" or "@cert-authority".
    if len(words) > 2 and not _HOST_KEY_TYPES.fullmatch(words[0]) and words[0][0] != "@":
        words = words[1:]
    if len(words) >= 2 and _HOST_KEY_TYPES.fullmatch(words[0]):
        try:
            key = asyncssh.import_public_key(f"{words[0]} {words[1]}")
        except (asyncssh.KeyImportError, ValueError):
            pass
        else:
            return " ".join(key.export_public_key().decode().split()[:2])
    raise ValueError("must be one public key, e.g. the line in /etc/ssh/ssh_host_ed25519_key.pub")


def host_key_fingerprint(host_key: str) -> str:
    """As shown by ``ssh-keygen -l``."""
    return asyncssh.import_public_key(host_key).get_fingerprint()


def _message(output: bytes) -> str:
    text = output.decode(errors="replace")
    if "PRIVATE KEY" in text:  # it must not end up in the database
        return "(output omitted, it contains a private key)"
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return text[-_MAX_MESSAGE:]


async def _read(reader: asyncssh.SSHReader[bytes]) -> bytes:
    data = b""
    while chunk := await reader.read(_MAX_OUTPUT + 1 - len(data)):
        data += chunk
        if len(data) > _MAX_OUTPUT:
            raise SshError("the host sent too much output")
    return data


async def _request(conn: asyncssh.SSHClientConnection, command: str, data: bytes = b"") -> str:
    process = await conn.create_process(command, encoding=None)
    try:
        process.stdin.write(data)
        process.stdin.write_eof()
    except BrokenPipeError:  # it has ended already; its error message says why
        pass
    out, err = await asyncio.gather(_read(process.stdout), _read(process.stderr))
    await process.wait_closed()
    if process.exit_status != 0:
        reason = _message(err) or f"exit status {process.exit_status}"
        raise SshError(f"the host refused {command!r}: {reason}")
    answer = _ANSWER.fullmatch(out.decode(errors="replace"))
    if answer is None:
        raise SshError(f"unexpected answer to {command!r}; is the forced command set up?")
    return answer[1] or ""


async def _deploy(host: Host, fingerprint: str, pem: bytes) -> Result:
    conn = await asyncssh.connect(
        host.address,
        host.port,
        username=host.username,
        client_keys=[asyncssh.import_private_key(host.private_key)],
        known_hosts=([asyncssh.import_public_key(host.host_key)], [], []),
        x509_trusted_certs=None,
        preferred_auth="publickey",
        # Nothing from the environment: no ~/.ssh/config, no agent.
        config=None,
        agent_path=None,
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        login_timeout=CONNECT_TIMEOUT_SECONDS,
    )
    try:
        reported = await _request(conn, "check")
        if reported == fingerprint:
            return Result(reported, changed=False)
        try:
            after = await _request(conn, "apply", pem)
        except SshError as exc:
            raise SshError(str(exc), reported) from exc
        if after != fingerprint:
            raise SshError("the host reports another certificate than the one sent", after)
        return Result(after, changed=True)
    finally:
        conn.abort()  # does not wait for the host


def deploy(host: Host, fingerprint: str, pem: bytes) -> Result:
    """Send the certificate, unless the host uses it already. Raises ``SshError``."""

    async def run() -> Result:
        async with asyncio.timeout(TOTAL_TIMEOUT_SECONDS):
            return await _deploy(host, fingerprint, pem)

    try:
        return asyncio.run(run())
    except asyncssh.HostKeyNotVerifiable as exc:
        raise SshError(
            "the host key is not the one that was entered: the host was reinstalled, "
            "or this is another host"
        ) from exc
    except asyncssh.PermissionDenied as exc:
        raise SshError("the host refused the user name or the key") from exc
    except asyncssh.Error as exc:
        raise SshError(f"SSH error: {_message(exc.reason.encode())}") from exc
    except TimeoutError as exc:
        raise SshError("the host did not answer in time") from exc
    except OSError as exc:
        raise SshError(f"cannot connect: {exc.strerror or 'network error'}") from exc
