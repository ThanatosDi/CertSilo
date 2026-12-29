import socket

import pytest

from certsilo.url_guard import (
    BlockedUrlError,
    UnresolvedHostError,
    check_outbound_host,
    check_outbound_url,
    parse_allowed,
)

PUBLIC = "93.184.215.14"


@pytest.fixture
def dns(monkeypatch):
    """Answers of the DNS, by name. IP addresses are resolved as usual."""
    names = {"public.example": [PUBLIC, "2606:2800:21f:cb07::1"]}
    real = socket.getaddrinfo

    def _getaddrinfo(host, *args, **kwargs):
        if host in names:
            return [(0, 0, 0, "", (address, 0)) for address in names[host]]
        return real(host, *args, flags=socket.AI_NUMERICHOST, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)
    return names


@pytest.mark.parametrize(
    "address",
    [
        "10.1.2.3",
        "172.18.0.2",
        "192.168.1.1",
        "127.0.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "::",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "2002:7f00:1::",
    ],
)
def test_internal_addresses(dns, address):
    dns["rebind.example"] = [PUBLIC, address]  # one of several is enough
    for host in (address, "rebind.example"):
        with pytest.raises(BlockedUrlError, match="internal address"):
            check_outbound_host(host, [])
    allowed = [parse_allowed(address.removeprefix("::ffff:"))]
    assert check_outbound_host(address, allowed) is True


# Other notations of 127.0.0.1 that connect() accepts.
@pytest.mark.parametrize("host", ["2130706433", "0x7f000001", "127.1", "0177.0.0.1"])
def test_unusual_notations(dns, host):
    with pytest.raises(BlockedUrlError):
        check_outbound_url(f"https://{host}/", [])


def test_public_and_unknown_hosts(dns):
    assert check_outbound_host("public.example", []) is False
    check_outbound_url("https://public.example:8443/directory?x=1", [])
    with pytest.raises(UnresolvedHostError):
        check_outbound_host("unknown.example", [])


def test_allow_list(dns):
    dns["ca.internal"] = ["10.0.0.5", "10.0.0.6"]
    check_outbound_host("CA.internal.", ["ca.internal"])
    check_outbound_host("ca.internal", ["10.0.0.0/24"])
    for entries in (["internal"], ["10.0.0.5/32"], ["fd00::/8"]):
        with pytest.raises(BlockedUrlError):
            check_outbound_host("ca.internal", entries)


def test_plain_http_only_if_allowed(dns):
    url = "http://public.example/"
    with pytest.raises(BlockedUrlError, match="https"):
        check_outbound_url(url, [])
    check_outbound_url(url, [], require_https=False)
    check_outbound_url(url, ["public.example"])


@pytest.mark.parametrize(
    "url",
    [
        "",
        "public.example",
        "https://",
        "ftp://public.example/",
        "https://user:hunter2@public.example/",
        "https://public.example/#hunter2",
        "https://127.0.0.1\\@public.example/hunter2",
        "https://public.example/a b",
        "https://public.example:99999/",
        "https://[::1/",
    ],
)
def test_malformed_urls(dns, url):
    with pytest.raises(BlockedUrlError) as exc:
        check_outbound_url(url, ["public.example"])
    assert "hunter2" not in str(exc.value)
