'''Robust URL parsing shared by every URL rule (standard library only).

Parsing mirrors what a browser would do rather than what a strict RFC parser does, because the
attacker's goal is to fool the *browser's* reading of the address:
  * tabs/newlines are dropped and backslashes count as slashes,
  * the part before the LAST "@" in the authority is user-info, not the host,
  * IPv4 addresses may be written as decimal, hex, octal or short forms (http://3232235777),
  * full-width and ideographic dots are treated as dots, Unicode is NFKC-normalised.
'''
from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from .idn import DOT_LIKE

_SCHEME_RE = re.compile(r'^(https?):(/{0,2})', re.IGNORECASE)
_OTHER_SCHEME_RE = re.compile(r'^(javascript|data|vbscript|file|ftp|blob):', re.IGNORECASE)
_STRIP_RE = re.compile(r'[\t\r\n]')
_IPV4_LIKE = re.compile(r'^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$', re.IGNORECASE)

# Two-part public suffixes where the registrable domain has three labels (example.co.uk).
# This is a deliberately small built-in list; the full Public Suffix List is not bundled so the
# project keeps zero extra dependencies. Add entries here if you scan other regions heavily.
MULTI_PART_SUFFIXES = frozenset({
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'org.nz', 'net.nz',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'edu.in', 'res.in', 'nic.in', 'firm.in',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'co.kr', 'or.kr', 'go.kr',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'com.hk', 'com.tw', 'com.sg', 'com.my',
    'com.br', 'net.br', 'org.br', 'gov.br', 'com.mx', 'com.ar', 'com.co', 'com.pe',
    'co.za', 'org.za', 'com.ng', 'com.eg', 'com.tr', 'com.pk', 'com.bd', 'com.ph',
    'co.id', 'co.th', 'co.il', 'com.ua', 'com.vn', 'com.sa', 'com.pl', 'com.ru',
})


@dataclass(frozen=True)
class UrlInfo:
    raw: str                 # what the user supplied (stripped)
    url: str                 # with a scheme added when missing
    scheme: str | None       # 'http'/'https' as typed, None when the user typed none
    scheme_other: str | None  # 'javascript', 'data', ... when a non-web scheme was typed
    malformed_scheme: bool   # e.g. 'http:example.com' (missing //)
    host: str                # normalised, punycode labels decoded to Unicode
    host_ascii: str          # ASCII/punycode form (what DNS sees)
    labels: tuple[str, ...]
    had_punycode: bool       # some label started with 'xn--'
    punycode_invalid: bool   # an 'xn--' label could not be decoded
    is_ip: bool
    ip: str | None           # canonical dotted/colon form when host is an IP
    ip_obfuscated: bool      # decimal / hex / octal / short IPv4 spelling
    userinfo: str | None     # text before '@' in the authority
    port: int | None
    port_invalid: bool
    path: str
    query: str
    subdomain: str
    registrable: str         # 'example.co.uk' for 'a.b.example.co.uk' (heuristic, see above)
    suffix: str              # 'co.uk'
    length: int


def parse_ip(host: str) -> tuple[str | None, bool]:
    '''Return (canonical_ip, obfuscated) when ``host`` is an IP literal in any browser spelling.'''
    try:
        return str(ipaddress.ip_address(host)), False
    except ValueError:
        pass
    if _IPV4_LIKE.match(host):
        try:
            return str(ipaddress.IPv4Address(socket.inet_aton(host))), True
        except OSError:
            pass
    return None, False


def split_host(labels: tuple[str, ...] | list[str]) -> tuple[str, str, str]:
    '''Return (subdomain, registrable_domain, suffix) using the built-in suffix heuristic.'''
    labels = list(labels)
    if len(labels) < 2:
        host = '.'.join(labels)
        return '', host, ''
    n = 2 if len(labels) >= 3 and '.'.join(labels[-2:]) in MULTI_PART_SUFFIXES else 1
    suffix = '.'.join(labels[-n:])
    registrable = '.'.join(labels[-(n + 1):])
    subdomain = '.'.join(labels[:-(n + 1)])
    return subdomain, registrable, suffix


def registrable_domain(host: str) -> str:
    '''Organisational domain of a host name (what "same company" comparisons should use).'''
    host = host.strip().strip('.').lower()
    if not host:
        return ''
    return split_host(host.split('.'))[1]


def _decode_labels(labels: list[str]) -> tuple[list[str], bool, bool]:
    decoded, had, bad = [], False, False
    for label in labels:
        if label.startswith('xn--'):
            had = True
            try:
                decoded.append(label.encode('ascii').decode('idna'))
            except (UnicodeError, ValueError):
                bad = True
                decoded.append(label)
        else:
            decoded.append(label)
    return decoded, had, bad


def _to_ascii(labels: list[str]) -> str:
    out = []
    for label in labels:
        if label.isascii():
            out.append(label)
            continue
        try:
            out.append(label.encode('idna').decode('ascii'))
        except UnicodeError:
            out.append('xn--' + label.encode('punycode').decode('ascii'))
    return '.'.join(out)


def _empty(raw: str, url: str, scheme, other, malformed) -> UrlInfo:
    return UrlInfo(raw, url, scheme, other, malformed, '', '', (), False, False, False, None,
                   False, None, None, False, '', '', '', '', '', len(raw))


def parse_url(raw: str) -> UrlInfo:
    '''Parse any user-supplied string into a UrlInfo. Never raises.'''
    raw = _STRIP_RE.sub('', (raw or '').strip())
    # backslashes in the part before the query behave like slashes in browsers
    head, qsep, tail = raw.partition('?')
    cleaned = head.replace('\\', '/') + qsep + tail

    other_name = None
    other = _OTHER_SCHEME_RE.match(cleaned)
    if other:
        other_name = other.group(1).lower()
        if other_name != 'ftp':  # script/data/file schemes have no host to analyse
            return _empty(raw, cleaned, None, other_name, False)

    m = _SCHEME_RE.match(cleaned)
    if other_name == 'ftp':
        scheme, malformed, url = None, False, cleaned
    elif m:
        scheme = m.group(1).lower()
        url = scheme + '://' + cleaned[m.end():].lstrip('/')
        malformed = len(m.group(2)) != 2
    else:
        scheme, malformed = None, False
        url = 'https://' + cleaned.lstrip('/')

    try:
        parts = urlsplit(url)
        netloc = parts.netloc
        host = parts.hostname or ''
        path, query = parts.path, parts.query
        try:
            port, port_invalid = parts.port, False
        except ValueError:
            port, port_invalid = None, True
    except ValueError:  # e.g. unbalanced IPv6 bracket or invalid NFKC characters
        return _empty(raw, url, scheme, other_name, malformed)

    userinfo = netloc.rpartition('@')[0] if '@' in netloc else None
    if '%' in host:
        host = unquote(host)
        if '@' in host:  # '%40' smuggled an '@' into the host
            userinfo, host = host.rsplit('@', 1)
    for dot in DOT_LIKE:
        host = host.replace(dot, '.')
    host = unicodedata.normalize('NFKC', host).strip('.').lower()

    ip, obfuscated = parse_ip(host) if host else (None, False)
    if ip:
        return UrlInfo(raw, url, scheme, other_name, malformed, host, host, (host,), False, False, True,
                       ip, obfuscated, userinfo, port, port_invalid, path, query, '', host, '',
                       len(raw))

    labels, had_puny, puny_bad = _decode_labels(host.split('.') if host else [])
    sub, reg, suffix = split_host(labels) if labels else ('', '', '')
    return UrlInfo(
        raw=raw, url=url, scheme=scheme, scheme_other=other_name, malformed_scheme=malformed,
        host='.'.join(labels), host_ascii=_to_ascii(labels), labels=tuple(labels),
        had_punycode=had_puny, punycode_invalid=puny_bad, is_ip=False, ip=None,
        ip_obfuscated=False, userinfo=userinfo, port=port, port_invalid=port_invalid,
        path=path, query=query, subdomain=sub, registrable=reg, suffix=suffix, length=len(raw),
    )
