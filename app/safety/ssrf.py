"""SSRF protection, DNS-rebinding-safe pinned IP transport, and streaming safe HTTP fetch."""
from __future__ import annotations

import ipaddress
import socket
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.config import get_settings

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}

ALLOWED_SCHEMES = {"http", "https"}


class SSRFError(ValueError):
    """Raised when a URL fails SSRF or safety validation."""


def is_ip_blocked(ip_str: str) -> bool:
    """Return True if the IP address is private, loopback, link-local, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True

    # Carrier-grade NAT 100.64.0.0/10
    if isinstance(ip, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip in cgnat:
            return True

    return False


def is_inprocess_demo_url(url: str) -> bool:
    """Return True ONLY for the internal in-process demo-site sentinel URL."""
    parsed = urlparse((url or "").strip())
    return (
        parsed.scheme.lower() in ALLOWED_SCHEMES
        and (parsed.hostname or "").lower().rstrip(".") == "demo-site.local"
        and parsed.path.startswith("/demo-site")
    )


def validate_url_ssrf_with_ip(
    url: str, *, allow_local_sample: bool = False
) -> tuple[str, Optional[str]]:
    """Validate URL, resolve DNS once, validate every returned IP, and return (url, pinned_ip)."""
    if not url or not isinstance(url, str):
        raise SSRFError("URL is required.")

    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")

    if not parsed.netloc or not parsed.hostname:
        raise SSRFError("Invalid URL: missing hostname.")

    if parsed.username or parsed.password:
        raise SSRFError("URLs with embedded credentials are not allowed.")

    hostname = parsed.hostname.lower().rstrip(".")

    # Built-in local sample site exception (strictly 127.0.0.1 / localhost / in-process demo-site)
    if allow_local_sample and (
        hostname in {"127.0.0.1", "localhost"} or is_inprocess_demo_url(url)
    ):
        pinned = "127.0.0.1" if hostname in {"127.0.0.1", "localhost"} else None
        return url, pinned

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
        raise SSRFError(f"Blocked internal or metadata hostname: {hostname}")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if is_ip_blocked(hostname):
            raise SSRFError(f"Blocked non-public IP address: {hostname}")
        return url, str(ip_obj)
    except ValueError:
        pass

    # Single DNS resolution (protects against DNS rebinding; checks all A/AAAA records)
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    if not addr_info:
        raise SSRFError(f"No DNS records found for '{hostname}'.")

    first_ip: Optional[str] = None
    for _family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0].split("%")[0]
        if is_ip_blocked(ip_str):
            raise SSRFError(
                f"Hostname '{hostname}' resolves to a restricted IP ({ip_str})."
            )
        if first_ip is None:
            first_ip = ip_str

    return url, first_ip


def validate_url_ssrf(url: str, *, allow_local_sample: bool = False) -> str:
    """Validate a URL scheme, hostname, and resolved IPs against SSRF rules.

    Returns the normalized URL if safe; raises SSRFError otherwise.
    """
    normalized, _pinned_ip = validate_url_ssrf_with_ip(url, allow_local_sample=allow_local_sample)
    return normalized


class PinnedIPTransport(httpx.AsyncHTTPTransport):
    """Custom httpx transport that connects to a pre-validated pinned IP while preserving Host & TLS SNI."""

    def __init__(self, pinned_ips: dict[str, str], **kwargs) -> None:
        super().__init__(**kwargs)
        self._pinned_ips = pinned_ips

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        import httpcore
        from httpx._transports.default import AsyncResponseStream, map_httpcore_exceptions

        orig_host = (request.url.host or "").lower().rstrip(".")
        pinned_ip = request.extensions.get("cph_pinned_ip") or self._pinned_ips.get(orig_host)

        raw_headers = list(request.headers.raw)
        has_host = any(k.lower() == b"host" for k, _ in raw_headers)
        if not has_host and request.url.netloc:
            raw_headers.insert(0, (b"host", request.url.netloc))

        extensions = dict(request.extensions)
        if request.url.scheme == "https" and orig_host and "sni_hostname" not in extensions:
            extensions["sni_hostname"] = orig_host

        connect_host = pinned_ip.encode("ascii") if pinned_ip else request.url.raw_host
        port = request.url.port
        if port is None:
            port = 443 if request.url.scheme == "https" else 80

        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=connect_host,
                port=port,
                target=request.url.raw_path,
            ),
            headers=raw_headers,
            content=request.stream,
            extensions=extensions,
        )
        with map_httpcore_exceptions():
            resp = await self._pool.handle_async_request(req)

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=AsyncResponseStream(resp.stream),
            extensions=resp.extensions,
        )


async def safe_fetch(
    url: str,
    *,
    allow_local_sample: bool = False,
    timeout: Optional[float] = None,
    max_redirects: Optional[int] = None,
    max_bytes: Optional[int] = None,
    headers: Optional[dict[str, str]] = None,
) -> tuple[httpx.Response, list[str]]:
    """Fetch a URL safely with DNS-pinned SSRF checks on every hop and streaming max_bytes abort.

    Returns (final_response, redirect_chain_urls).
    """
    settings = get_settings()
    timeout = timeout or settings.http_timeout_seconds
    max_redirects = max_redirects if max_redirects is not None else settings.max_http_redirects
    max_bytes = max_bytes or settings.max_response_bytes

    req_headers = {
        "User-Agent": settings.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    if headers:
        req_headers.update(headers)

    current_url, pinned_ip = validate_url_ssrf_with_ip(url, allow_local_sample=allow_local_sample)
    chain: list[str] = [current_url]
    pinned_map: dict[str, str] = {}

    if allow_local_sample and is_inprocess_demo_url(current_url):
        from app.main import app as main_app

        client_cm = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main_app),
            follow_redirects=False,
            timeout=httpx.Timeout(timeout),
        )
    else:
        parsed_init = urlparse(current_url)
        if pinned_ip and parsed_init.hostname:
            pinned_map[parsed_init.hostname.lower().rstrip(".")] = pinned_ip
        client_cm = httpx.AsyncClient(
            transport=PinnedIPTransport(pinned_map, verify=True),
            follow_redirects=False,
            timeout=httpx.Timeout(timeout),
        )

    async with client_cm as client:
        for _ in range(max_redirects + 1):
            parsed_cur = urlparse(current_url)
            if pinned_ip and parsed_cur.hostname:
                pinned_map[parsed_cur.hostname.lower().rstrip(".")] = pinned_ip

            ext = {"cph_pinned_ip": pinned_ip} if pinned_ip else {}
            async with client.stream(
                "GET", current_url, headers=req_headers, extensions=ext
            ) as resp:
                if resp.is_redirect and "location" in resp.headers:
                    next_url = urljoin(current_url, resp.headers["location"])
                    current_url, pinned_ip = validate_url_ssrf_with_ip(
                        next_url, allow_local_sample=allow_local_sample
                    )
                    chain.append(current_url)
                    continue

                cl_hdr = resp.headers.get("content-length")
                if cl_hdr and cl_hdr.isdigit() and int(cl_hdr) > max_bytes:
                    raise SSRFError(
                        f"Response exceeded maximum allowed size ({max_bytes} bytes)."
                    )

                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise SSRFError(
                            f"Response exceeded maximum allowed size ({max_bytes} bytes)."
                        )
                    chunks.append(chunk)

                raw_content = b"".join(chunks)
                # Strip content-encoding because aiter_bytes already decoded transport encoding
                filtered_headers = [
                    (k, v)
                    for k, v in resp.headers.raw
                    if k.lower() not in {b"content-encoding", b"content-length"}
                ]
                return (
                    httpx.Response(
                        status_code=resp.status_code,
                        headers=filtered_headers,
                        content=raw_content,
                        request=resp.request,
                        extensions=resp.extensions,
                    ),
                    chain,
                )

    raise SSRFError(f"Exceeded maximum redirect limit ({max_redirects}).")
