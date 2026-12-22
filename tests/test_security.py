import asyncio
import ipaddress

import httpx
import pytest

from app import security
from app.security import (
    GuardedNetworkBackend,
    ResponseTooLargeError,
    TooManyRedirectsError,
    UnsafeURLError,
    build_client,
    fetch,
    is_public_ip,
    validate_url,
)


def run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize(
    "addr",
    [
        "127.0.0.1",  # loopback
        "10.0.0.5",  # RFC 1918
        "172.16.3.4",
        "192.168.1.1",
        "169.254.169.254",  # link-local / cloud metadata
        "100.64.0.1",  # carrier-grade NAT
        "0.0.0.0",  # unspecified
        "224.0.0.1",  # multicast
        "240.0.0.1",  # reserved
        "255.255.255.255",
        "::1",
        "fe80::1",
        "fc00::1",  # unique local
        "ff02::1",  # multicast
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:169.254.169.254",
        "2002:a00:1::",  # 6to4 wrapping 10.0.0.1
        "64:ff9b::a00:1",  # NAT64 wrapping 10.0.0.1
    ],
)
def test_non_public_addresses_are_blocked(addr):
    assert not is_public_ip(ipaddress.ip_address(addr))


@pytest.mark.parametrize("addr", ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_addresses_are_allowed(addr):
    assert is_public_ip(ipaddress.ip_address(addr))


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "javascript:alert(1)",
        "http:///nohost",
        "https://user:pass@example.com/",
    ],
)
def test_validate_url_rejects_bad_urls(url, fake_dns):
    with pytest.raises(UnsafeURLError):
        run(validate_url(url))


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/",
        "http://10.1.2.3/",
    ],
)
def test_validate_url_rejects_private_ip_literals(url, fake_dns):
    with pytest.raises(UnsafeURLError):
        run(validate_url(url))


def test_validate_url_rejects_hostname_resolving_to_private(fake_dns):
    fake_dns["internal.example"] = ["10.0.0.7"]
    with pytest.raises(UnsafeURLError):
        run(validate_url("https://internal.example/"))


def test_validate_url_rejects_if_any_resolved_address_is_private(fake_dns):
    fake_dns["mixed.example"] = ["93.184.216.34", "127.0.0.1"]
    with pytest.raises(UnsafeURLError):
        run(validate_url("https://mixed.example/"))


def test_validate_url_accepts_public_host(fake_dns):
    assert run(validate_url("https://example.com/page")).host == "example.com"


@pytest.mark.parametrize(
    "url",
    ["http://localhost:8000/", "http://0x7f000001/", "http://2130706433/"],  # 127.0.0.1 encodings
)
def test_loopback_aliases_are_blocked_with_real_resolver(url):
    with pytest.raises(UnsafeURLError):
        run(validate_url(url))


def test_network_backend_refuses_private_connect(fake_dns):
    fake_dns["rebind.example"] = ["127.0.0.1"]
    backend = GuardedNetworkBackend()
    with pytest.raises(UnsafeURLError):
        run(backend.connect_tcp("rebind.example", 80, timeout=1))
    with pytest.raises(UnsafeURLError):
        run(backend.connect_tcp("169.254.169.254", 80, timeout=1))


def test_production_client_verifies_tls_and_ignores_env_proxies():
    client = build_client()
    try:
        assert isinstance(client._transport, security.GuardedTransport)
        ctx = client._transport._pool._ssl_context
        assert ctx.verify_mode.name == "CERT_REQUIRED"
        assert ctx.check_hostname is True
        assert client.follow_redirects is False
        assert client.trust_env is False
    finally:
        run(client.aclose())


def _mock_client(handler):
    return build_client(transport=httpx.MockTransport(handler))


def test_redirect_to_private_address_is_blocked(fake_dns):
    def handler(request):
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    async def go():
        async with _mock_client(handler) as client:
            await fetch(client, "https://example.com/")

    with pytest.raises(UnsafeURLError):
        run(go())


def test_redirect_to_internal_hostname_is_blocked(fake_dns):
    fake_dns["intranet.example"] = ["192.168.0.10"]

    def handler(request):
        return httpx.Response(301, headers={"location": "http://intranet.example/admin"})

    async def go():
        async with _mock_client(handler) as client:
            await fetch(client, "https://example.com/")

    with pytest.raises(UnsafeURLError):
        run(go())


def test_safe_redirects_are_followed(fake_dns):
    def handler(request):
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/final"})
        return httpx.Response(200, text="<html>ok</html>")

    async def go():
        async with _mock_client(handler) as client:
            return await fetch(client, "https://example.com/start")

    result = run(go())
    assert result.status_code == 200
    assert result.url == "https://example.com/final"
    assert "ok" in result.text


def test_redirect_loop_hits_hop_limit(fake_dns):
    def handler(request):
        return httpx.Response(302, headers={"location": "/again"})

    async def go():
        async with _mock_client(handler) as client:
            await fetch(client, "https://example.com/", max_redirects=3)

    with pytest.raises(TooManyRedirectsError):
        run(go())


def test_response_size_is_capped(fake_dns):
    def handler(request):
        return httpx.Response(200, content=b"x" * 5000)

    async def go():
        async with _mock_client(handler) as client:
            await fetch(client, "https://example.com/", max_bytes=1000)

    with pytest.raises(ResponseTooLargeError):
        run(go())


def test_overall_deadline_is_enforced(fake_dns):
    async def handler(request):
        await asyncio.sleep(5)
        return httpx.Response(200)

    async def go():
        async with _mock_client(handler) as client:
            await fetch(client, "https://example.com/", deadline=0.2)

    with pytest.raises(httpx.TimeoutException):
        run(go())
