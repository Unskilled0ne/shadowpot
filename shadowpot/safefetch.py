"""Outbound fetching for attacker-supplied URLs without server-side request forgery.

Every URL a honeypot visitor types is hostile. Fetching it naively lets an attacker
make the honeypot reach services that are only reachable from inside the lab
(the SOAR API, Prometheus, the Docker socket proxy, cloud metadata). The checks here
run at connect time, on the address actually being dialled, so they also hold across
redirects and DNS rebinding: a name that resolves to a public address during a
pre-check and to 127.0.0.1 a moment later is still refused.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from urllib.parse import urljoin

import urllib3
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError

USER_AGENT = "Wget/1.21.3"
MAX_REDIRECTS = 3


class BlockedDestination(Exception):
    """The URL resolves to an address the honeypot must never contact."""


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def _resolve_public(host: str, port: int) -> list[tuple]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedDestination(f"cannot resolve {host}: {exc}") from exc
    public = [info for info in infos if is_public(info[4][0])]
    if not public:
        addresses = sorted({info[4][0] for info in infos})
        raise BlockedDestination(f"{host} resolves only to non-public addresses {addresses}")
    # One private answer next to public ones is a rebinding attempt; refuse the name.
    if len(public) != len(infos):
        raise BlockedDestination(f"{host} mixes public and non-public addresses")
    return public


class _GuardedConnectionMixin:
    """Dial only vetted public addresses, keeping the hostname for Host and SNI."""

    def _new_conn(self) -> socket.socket:  # type: ignore[override]
        last_error: OSError | None = None
        for family, socktype, proto, _, sockaddr in _resolve_public(self._dns_host, self.port):
            sock = socket.socket(family, socktype, proto)
            try:
                sock.settimeout(self.timeout if isinstance(self.timeout, (int, float)) else 5.0)
                sock.connect(sockaddr)
                peer = sock.getpeername()[0]
                if not is_public(peer):
                    raise BlockedDestination(f"connected peer {peer} is not public")
                return sock
            except BlockedDestination:
                sock.close()
                raise
            except OSError as exc:
                sock.close()
                last_error = exc
        raise NewConnectionError(self, f"could not connect to {self._dns_host}: {last_error}")


class GuardedHTTPConnection(_GuardedConnectionMixin, HTTPConnection):
    pass


class GuardedHTTPSConnection(_GuardedConnectionMixin, HTTPSConnection):
    pass


class GuardedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = GuardedHTTPConnection


class GuardedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = GuardedHTTPSConnection


def _pool_manager() -> urllib3.PoolManager:
    # No proxy support on purpose: environment proxies would bypass the address checks.
    manager = urllib3.PoolManager(
        num_pools=4,
        cert_reqs="CERT_NONE",  # malware hosts rarely have valid certificates; we only capture
        retries=False,
        headers={"User-Agent": USER_AGENT},
    )
    manager.pool_classes_by_scheme = {
        "http": GuardedHTTPConnectionPool,
        "https": GuardedHTTPSConnectionPool,
    }
    return manager


_MANAGER = _pool_manager()
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def fetch(url: str, max_bytes: int, timeout: float = 5.0) -> tuple[int, Iterable[bytes], str]:
    """Return (status, body chunks, final URL). Raises BlockedDestination on SSRF attempts."""
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        scheme = urllib3.util.parse_url(current).scheme
        if scheme not in ("http", "https"):
            raise BlockedDestination(f"scheme {scheme!r} is not allowed")
        response = _MANAGER.request(
            "GET",
            current,
            preload_content=False,
            redirect=False,
            timeout=urllib3.Timeout(connect=timeout, read=timeout),
        )
        if response.status in (301, 302, 303, 307, 308) and response.headers.get("Location"):
            current = urljoin(current, response.headers["Location"])
            response.release_conn()
            continue
        return response.status, _chunks(response, max_bytes), current
    raise BlockedDestination(f"more than {MAX_REDIRECTS} redirects")


def _chunks(response, max_bytes: int):
    """Yield the body up to max_bytes, cutting the final chunk rather than dropping it."""
    remaining = max_bytes
    try:
        for chunk in response.stream(8192):
            if remaining <= 0:
                break
            yield chunk[:remaining]
            remaining -= len(chunk)
    finally:
        response.release_conn()
