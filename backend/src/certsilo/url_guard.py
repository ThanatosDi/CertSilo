"""Keeps servers that users can choose (CA, Bitwarden, notifications) out of the internal network.

Checked before the request; lego and the SDKs then resolve the name again and may follow
redirects. So this stops internal addresses that were entered, but not somebody who controls the
DNS or the web server of a public name.
"""

import re
import socket
from collections.abc import Collection
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from urllib.parse import urlsplit

from apprise.utils.http import is_public_ip_address

_HOST_NAME_RE = re.compile(r"[a-z0-9_]([a-z0-9._-]*[a-z0-9])?")


class BlockedUrlError(ValueError):
    """Must not be contacted. The message does not repeat the URL, which may hold credentials."""


class UnresolvedHostError(BlockedUrlError):
    """May be temporary."""


def parse_allowed(entry: str) -> str:
    """An entry of CERTSILO_OUTBOUND_ALLOW_HOSTS or CERTSILO_SSH_ALLOW_HOSTS, normalised:
    host name, IP address or CIDR."""
    entry = entry.strip().lower().rstrip(".")
    try:
        return str(ip_network(entry, strict=False))
    except ValueError:
        if not _HOST_NAME_RE.fullmatch(entry):
            raise ValueError(
                f"{entry!r} is not a host name, IP address or CIDR range (without scheme and port)"
            ) from None
        return entry


def _resolve(host: str) -> set[IPv4Address | IPv6Address]:
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise UnresolvedHostError("the host name cannot be resolved") from exc
    addresses = {ip_address(sockaddr[0].partition("%")[0]) for *_, sockaddr in found}
    return {getattr(address, "ipv4_mapped", None) or address for address in addresses}


def check_outbound_host(host: str, allow_hosts: Collection[str]) -> bool:
    """Raise ``BlockedUrlError`` if any address of the host is not public.

    Returns whether it was allowed by ``allow_hosts``, the setting.
    """
    host = host.strip("[]").lower().rstrip(".")
    if not host:
        raise BlockedUrlError("the host name is missing")
    if host in allow_hosts:
        return True
    networks = [ip_network(entry) for entry in allow_hosts if "/" in entry]
    unlisted = {a for a in _resolve(host) if not any(a in network for network in networks)}
    if not all(a.is_global and is_public_ip_address(a) for a in unlisted):
        raise BlockedUrlError(
            "the host has an internal address; if that is intended, "
            "add it to CERTSILO_OUTBOUND_ALLOW_HOSTS"
        )
    return not unlisted


def resolve_listed_host(host: str, allow_hosts: Collection[str]) -> IPv4Address | IPv6Address:
    """For SSH: only hosts in ``allow_hosts`` (CERTSILO_SSH_ALLOW_HOSTS), public ones too.

    Connect to the returned address, so that the name is not resolved again after the check.
    """
    if not allow_hosts:
        raise BlockedUrlError("CERTSILO_SSH_ALLOW_HOSTS is not set, so SSH is turned off")
    host = host.lower().rstrip(".")
    addresses = _resolve(host)
    if host not in allow_hosts:
        networks = [ip_network(entry) for entry in allow_hosts if "/" in entry]
        addresses = {a for a in addresses if any(a in network for network in networks)}
    if not addresses:
        raise BlockedUrlError("the host is not listed in CERTSILO_SSH_ALLOW_HOSTS")
    return min(addresses, key=lambda a: (a.version, int(a)))


def check_outbound_url(
    url: str, allow_hosts: Collection[str], *, require_https: bool = True
) -> None:
    """Also refuses credentials and fragments. Plain HTTP only for hosts in ``allow_hosts``."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port  # raises if it is invalid
    except ValueError as exc:
        raise BlockedUrlError("not a valid URL") from exc
    if parts.scheme not in ("https", "http") or not host:
        raise BlockedUrlError("must be a URL that starts with https://")
    # The parsers of the clients may read these characters differently from this one.
    if "@" in parts.netloc or "#" in url or "\\" in url or re.search(r"\s", url):
        raise BlockedUrlError("must not contain user names, fragments, spaces or backslashes")
    allowed = check_outbound_host(host, allow_hosts)
    if require_https and parts.scheme != "https" and not allowed:
        raise BlockedUrlError("must start with https://")
