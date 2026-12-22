"""Outbound request safety: SSRF protection, redirect handling and size limits.

Every URL the service fetches is user-controlled (either the page to analyse or
links found on that page), so outbound traffic is guarded at two layers:

1. **Pre-flight validation** (``validate_url``): only ``http``/``https`` URLs with a
   hostname are allowed, embedded credentials are rejected, and the hostname is
   resolved so that *every* resolved address can be checked against the
   blocklist (private, loopback, link-local, reserved, multicast, ...).
2. **Connection-time enforcement** (``GuardedNetworkBackend``): the HTTP
   transport resolves the host again at connect time, re-checks every address
   and connects to the vetted IP directly. This closes the DNS-rebinding gap
   between validation and connection. TLS is still verified against the
   original hostname.

Redirects are never followed automatically; ``fetch`` follows them manually,
re-validating each hop and enforcing a hop limit, a response-size cap and an
overall deadline.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Iterable

import certifi
import httpcore
import httpx

ALLOWED_SCHEMES = frozenset({"http", "https"})
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB
REQUEST_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
OVERALL_DEADLINE_SECONDS = 20.0
USER_AGENT = (
    "LinkAnalysisBot/1.0 (+https://github.com/Sarika1205/link-analysis-fastapi)"
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


class UnsafeURLError(ValueError):
    """The URL is not allowed to be fetched (bad scheme or non-public address)."""


class ResponseTooLargeError(Exception):
    """The response body exceeded ``MAX_RESPONSE_BYTES``."""


class TooManyRedirectsError(Exception):
    """The redirect chain exceeded ``MAX_REDIRECTS`` hops."""


def is_public_ip(ip: IPAddress) -> bool:
    """Return True only for globally routable unicast addresses."""
    if isinstance(ip, ipaddress.IPv6Address):
        # Unwrap IPv4-mapped (::ffff:a.b.c.d) and 6to4 (2002::/16) addresses
        # so that an embedded private IPv4 address cannot slip through.
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is not None:
            return is_public_ip(embedded)
        if ip.teredo is not None:
            return False
        if ip in _NAT64_PREFIX:
            return is_public_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.is_site_local:
            return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


async def resolve_host(host: str, port: int) -> list[IPAddress]:
    """Resolve ``host`` to all of its IP addresses (IP literals are returned as-is)."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Could not resolve host '{host}'") from exc
    addresses: list[IPAddress] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        # Strip any IPv6 zone id (fe80::1%eth0) before parsing.
        addr = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
        if addr not in addresses:
            addresses.append(addr)
    if not addresses:
        raise UnsafeURLError(f"Could not resolve host '{host}'")
    return addresses


def _ensure_all_public(host: str, addresses: Iterable[IPAddress]) -> None:
    for addr in addresses:
        if not is_public_ip(addr):
            raise UnsafeURLError(
                f"Host '{host}' resolves to a non-public address ({addr}); refusing to fetch"
            )


async def resolve_public_addresses(host: str, port: int) -> list[IPAddress]:
    """Resolve ``host`` and fail unless every resolved address is public."""
    addresses = await resolve_host(host, port)
    _ensure_all_public(host, addresses)
    return addresses


async def validate_url(url: str | httpx.URL) -> httpx.URL:
    """Validate a URL for outbound fetching and return it as ``httpx.URL``.

    Raises ``UnsafeURLError`` if the scheme is not http(s), the URL has no host
    or contains credentials, or any resolved address is non-public.
    """
    try:
        parsed = httpx.URL(str(url))
    except (httpx.InvalidURL, ValueError) as exc:
        raise UnsafeURLError("Malformed URL") from exc

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http and https URLs are allowed")
    if not parsed.host:
        raise UnsafeURLError("URL must include a hostname")
    if parsed.userinfo:
        raise UnsafeURLError("URLs with embedded credentials are not allowed")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    await resolve_public_addresses(parsed.host, port)
    return parsed


class GuardedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Network backend that only opens TCP connections to public addresses.

    The host is resolved at connect time, all addresses are checked, and the
    connection is made to a vetted IP, so a DNS answer cannot change between
    the check and the connect.
    """

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        addresses = await resolve_public_addresses(host, port)
        last_error: Exception | None = None
        for addr in addresses:
            try:
                return await self._inner.connect_tcp(
                    str(addr),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_error = exc
        assert last_error is not None
        raise last_error

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise UnsafeURLError("Unix socket connections are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class GuardedTransport(httpx.AsyncHTTPTransport):
    """``httpx`` transport with TLS verification and the guarded network backend."""

    def __init__(self) -> None:
        super().__init__(verify=True, trust_env=False)
        ssl_context = ssl.create_default_context(cafile=certifi.where())
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=20,
            max_keepalive_connections=10,
            keepalive_expiry=5.0,
            network_backend=GuardedNetworkBackend(),
        )


def build_client(transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    """Create the HTTP client used for every outbound request.

    ``transport`` is injectable for tests; production always uses ``GuardedTransport``.
    """
    return httpx.AsyncClient(
        transport=transport or GuardedTransport(),
        headers={"User-Agent": USER_AGENT},
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False,
        trust_env=False,
    )


@dataclass
class FetchResult:
    url: str
    status_code: int
    headers: httpx.Headers
    body: bytes
    encoding: str | None

    @property
    def text(self) -> str:
        return self.body.decode(self.encoding or "utf-8", errors="replace")


async def _fetch(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    max_bytes: int,
    max_redirects: int,
) -> FetchResult:
    current = await validate_url(url)
    for _hop in range(max_redirects + 1):
        request = client.build_request(method, current)
        response = await client.send(request, stream=True)
        try:
            location = response.headers.get("location")
            if response.is_redirect and location:
                current = await validate_url(current.join(location))
                if response.status_code == 303:
                    method = "GET"
                continue

            body = bytearray()
            if max_bytes > 0:
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise ResponseTooLargeError(
                            f"Response exceeds the {max_bytes // (1024 * 1024)} MiB limit"
                        )
            return FetchResult(
                url=str(current),
                status_code=response.status_code,
                headers=response.headers,
                body=bytes(body),
                encoding=response.charset_encoding,
            )
        finally:
            await response.aclose()
    raise TooManyRedirectsError(f"Exceeded the maximum of {max_redirects} redirects")


async def fetch(
    client: httpx.AsyncClient,
    url: str,
    *,
    method: str = "GET",
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    deadline: float = OVERALL_DEADLINE_SECONDS,
) -> FetchResult:
    """Fetch ``url`` safely, following redirects manually with re-validation.

    ``max_bytes=0`` skips reading the body (used for status checks). The whole
    operation, including redirects and body download, is bounded by ``deadline``.
    """
    try:
        return await asyncio.wait_for(
            _fetch(client, method, url, max_bytes, max_redirects), timeout=deadline
        )
    except asyncio.TimeoutError as exc:
        raise httpx.TimeoutException(f"Request did not complete within {deadline:.0f}s") from exc
