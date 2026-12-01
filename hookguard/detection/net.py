'''Optional outbound lookups: short-link expansion (HEAD), TLS certificate probe, domain age.

Security model. The URLs we are asked to look at are attacker-controlled, so this module is a
potential server-side-request-forgery (SSRF) gadget. Every request therefore:
  * resolves the host itself and refuses ANY address that is not globally routable (loopback,
    private, link-local, carrier-grade NAT, multicast, reserved, IPv4-mapped/NAT64 forms of those);
  * connects to the resolved, already-checked IP (no second DNS lookup, so DNS rebinding cannot
    swap in an internal address between the check and the connection);
  * never follows redirects automatically: each hop is validated again, with a hop limit;
  * has a hard timeout and a response-size cap, and sends no cookies, referrer or credentials.

Privacy: these lookups tell a third party (the short-link service, the site itself, or the RDAP
registry) which address is being checked. They are therefore off unless the config enables them.
Nothing is written to disk; results are cached in memory only.
'''
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import quote, urljoin, urlsplit

_REDIRECT_CODES = (301, 302, 303, 307, 308)
_DOMAIN_RE = re.compile(r'^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$')
_NAT64 = ipaddress.ip_network('64:ff9b::/96')

# OpenSSL X509_V_ERR_* codes -> our labels
_TLS_CODES = {9: 'expired', 10: 'expired', 18: 'self_signed', 19: 'self_signed',
              62: 'hostname_mismatch', 64: 'hostname_mismatch', 2: 'untrusted', 20: 'untrusted',
              21: 'untrusted'}


class NetworkError(Exception):
    '''A lookup could not be completed safely. The message never contains user data.'''


@dataclass(frozen=True)
class TlsStatus:
    problem: str | None   # 'expired' | 'self_signed' | 'hostname_mismatch' | 'untrusted' | None
    reachable: bool = True


@dataclass(frozen=True)
class Expansion:
    final_url: str | None
    hops: tuple[str, ...] = ()
    error: str | None = None


class NetworkProvider(Protocol):
    def expand(self, url: str) -> Expansion: ...
    def tls_status(self, host: str, port: int) -> TlsStatus: ...
    def domain_age_days(self, domain: str) -> int | None: ...


class NullNetwork:
    '''Used when no provider is supplied: every lookup is "unknown".'''

    def expand(self, url: str) -> Expansion:
        return Expansion(None, (), 'network lookups are not available')

    def tls_status(self, host: str, port: int) -> TlsStatus:
        return TlsStatus(None, False)

    def domain_age_days(self, domain: str) -> int | None:
        return None


def is_public_ip(value: str) -> bool:
    '''True only for globally routable unicast addresses.'''
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return bool(ip.is_global and not ip.is_multicast)


class _TTLCache:
    def __init__(self, maxsize: int = 512, ttl: float = 3600.0) -> None:
        self._data: dict = {}
        self._lock = threading.Lock()
        self._max, self._ttl = maxsize, ttl

    def get(self, key):
        with self._lock:
            hit = self._data.get(key)
            if hit and hit[1] > time.monotonic():
                return True, hit[0]
            self._data.pop(key, None)
            return False, None

    def put(self, key, value) -> None:
        with self._lock:
            if len(self._data) >= self._max:
                self._data.pop(next(iter(self._data)))
            self._data[key] = (value, time.monotonic() + self._ttl)


class LiveNetwork:
    '''Real lookups. ``settings`` is a callable returning the config's ``network`` section, so a
    reloaded config (new timeout, etc.) applies immediately.

    ``allow_private=True`` disables the SSRF guard and exists ONLY so unit tests can talk to a
    local test server. Never enable it in production.'''

    def __init__(self, settings: Callable[[], Mapping], *, allow_private: bool = False) -> None:
        self._settings = settings
        self._allow_private = allow_private
        self._cache = _TTLCache()

    # ---- low level ---------------------------------------------------------------------------
    def _addresses(self, host: str, port: int) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise NetworkError('host name could not be resolved') from exc
        addrs = list(dict.fromkeys(info[4][0] for info in infos))
        if not addrs:
            raise NetworkError('host name could not be resolved')
        if not self._allow_private and not all(is_public_ip(a) for a in addrs):
            raise NetworkError('blocked: host resolves to a non-public address')
        return addrs

    def _connect(self, host: str, port: int, timeout: float) -> socket.socket:
        last: Exception | None = None
        for addr in self._addresses(host, port):
            try:
                return socket.create_connection((addr, port), timeout=timeout)
            except OSError as exc:
                last = exc
        raise NetworkError('could not connect') from last

    def _request(self, url: str, method: str, max_bytes: int, accept: str = '*/*',
                 extra: Mapping[str, str] | None = None) -> tuple[int, str | None, bytes]:
        '''One request, no redirect following. Returns (status, Location header, body).'''
        cfg = self._settings()
        timeout = float(cfg['timeout_seconds'])
        parts = urlsplit(url)
        if parts.scheme not in ('http', 'https') or not parts.hostname:
            raise NetworkError('only http and https links can be followed')
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        sock = self._connect(host, port, timeout)
        try:
            if parts.scheme == 'https':
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = sock  # already connected (and TLS-wrapped) to the vetted address
            target = (parts.path or '/') + (('?' + parts.query) if parts.query else '')
            default = 443 if parts.scheme == 'https' else 80
            headers = {'Host': host if port == default else f'{host}:{port}',
                       'User-Agent': str(cfg['user_agent']), 'Accept': accept,
                       'Connection': 'close', **(extra or {})}
            conn.request(method, target, headers=headers)
            resp = conn.getresponse()
            body = resp.read(max_bytes) if method == 'GET' else b''
            return resp.status, resp.getheader('Location'), body
        except ssl.SSLError as exc:
            raise NetworkError('TLS handshake failed') from exc
        except (OSError, http.client.HTTPException) as exc:
            raise NetworkError('request failed') from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _follow(self, url: str, method: str, max_bytes: int, accept: str = '*/*',
                extra: Mapping[str, str] | None = None) -> tuple[list[str], int, bytes]:
        '''Follow redirects manually (every hop is re-validated by _request).'''
        max_redirects = int(self._settings()['max_redirects'])
        hops, seen = [url], {url}
        for _ in range(max_redirects + 1):
            status, location, body = self._request(hops[-1], method, max_bytes, accept, extra)
            if status in (405, 501) and method == 'HEAD':  # server refuses HEAD: ask for 1 byte
                status, location, body = self._request(hops[-1], 'GET', 1, accept,
                                                       {'Range': 'bytes=0-0'})
            if status in _REDIRECT_CODES and location:
                nxt = urljoin(hops[-1], location.strip())
                if nxt in seen:
                    raise NetworkError('redirect loop')
                hops.append(nxt)
                seen.add(nxt)
                continue
            return hops, status, body
        raise NetworkError('too many redirects')

    # ---- features ----------------------------------------------------------------------------
    def expand(self, url: str) -> Expansion:
        '''Reveal where a (short) link finally leads, using HEAD requests only.'''
        hit, cached = self._cache.get(('expand', url))
        if hit:
            return cached
        try:
            hops, _status, _ = self._follow(url, 'HEAD', 0)
            result = Expansion(hops[-1], tuple(hops))
        except NetworkError as exc:
            result = Expansion(None, (url,), str(exc))
        self._cache.put(('expand', url), result)
        return result

    def tls_status(self, host: str, port: int) -> TlsStatus:
        '''Handshake with full verification; classify why verification failed, if it did.'''
        key = ('tls', host, port)
        hit, cached = self._cache.get(key)
        if hit:
            return cached
        timeout = float(self._settings()['timeout_seconds'])
        status = TlsStatus(None, False)
        try:
            sock = self._connect(host, port, timeout)
        except NetworkError:
            self._cache.put(key, status)
            return status
        try:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host):
                status = TlsStatus(None, True)
        except ssl.SSLCertVerificationError as exc:
            status = TlsStatus(_TLS_CODES.get(exc.verify_code, 'untrusted'), True)
        except (ssl.SSLError, OSError):
            status = TlsStatus(None, False)  # protocol error or reset: not enough to accuse
        finally:
            try:
                sock.close()
            except OSError:
                pass
        self._cache.put(key, status)
        return status

    def domain_age_days(self, domain: str) -> int | None:
        '''Age of the domain registration in days via public RDAP, or None when unknown.'''
        domain = domain.lower().strip('.')
        try:
            domain = domain.encode('idna').decode('ascii')
        except UnicodeError:
            return None
        if not _DOMAIN_RE.match(domain):
            return None
        hit, cached = self._cache.get(('age', domain))
        if hit:
            return cached
        age: int | None = None
        try:
            _, status, body = self._follow(
                f'https://rdap.org/domain/{quote(domain)}', 'GET',
                int(self._settings()['max_response_bytes']), accept='application/rdap+json')
            if status == 200:
                for event in json.loads(body.decode('utf-8', 'replace')).get('events', []):
                    if event.get('eventAction') == 'registration':
                        stamp = str(event['eventDate']).replace('Z', '+00:00')
                        when = datetime.fromisoformat(stamp)
                        if when.tzinfo is None:
                            when = when.replace(tzinfo=timezone.utc)
                        age = max((datetime.now(timezone.utc) - when).days, 0)
                        break
        except (NetworkError, ValueError, KeyError, TypeError, AttributeError):
            age = None
        self._cache.put(('age', domain), age)
        return age
