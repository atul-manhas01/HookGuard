'''Rule-based URL heuristics. Pure standard library, no model needed.'''
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

MAX_SCORE = 10  # scores at or above this saturate to 1.0

SUSPICIOUS_WORDS = ('secure', 'account', 'update', 'verify', 'login', 'signin',
                    'banking', 'wallet', 'confirm', 'password')
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
              'buff.ly', 'cutt.ly', 'rb.gy'}
RISKY_TLDS = {'zip', 'mov', 'xyz', 'top', 'click', 'country', 'gq', 'tk', 'ml',
              'cf', 'work', 'support'}
# brand keyword -> domains that legitimately own it (extend as you like)
BRANDS = {
    'paypal': ('paypal.com',),
    'apple': ('apple.com', 'icloud.com'),
    'google': ('google.com', 'google.co.in', 'gstatic.com', 'googleapis.com'),
    'microsoft': ('microsoft.com', 'live.com', 'office.com'),
    'amazon': ('amazon.com', 'amazon.in', 'amazon.co.uk'),
    'netflix': ('netflix.com',),
    'facebook': ('facebook.com',),
    'instagram': ('instagram.com',),
}


@dataclass
class RuleResult:
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def add(self, points: int, reason: str) -> None:
        self.score += points
        self.reasons.append(f'+{points}: {reason}')

    @property
    def normalized(self) -> float:
        return min(self.score / MAX_SCORE, 1.0)


def _normalize(raw: str) -> tuple[str, str | None, bool]:
    '''Return (url_with_scheme, scheme_typed_or_None, scheme_was_malformed).'''
    raw = raw.strip()
    m = re.match(r'^(https?):(/{0,2})', raw, re.IGNORECASE)
    if m:
        scheme = m.group(1).lower()
        rest = raw[m.end():].lstrip('/')
        return scheme + '://' + rest, scheme, len(m.group(2)) != 2
    return 'https://' + raw.lstrip('/'), None, False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _owns_brand(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith('.' + d) for d in domains)


def analyze_url(raw: str) -> RuleResult:
    result = RuleResult()
    tokens = raw.split()
    if len(tokens) > 1:
        result.reasons.append('note: input has spaces, only the first part was checked')
    raw = tokens[0] if tokens else ''

    url, scheme, malformed = _normalize(raw)
    parsed = urlparse(url)
    host = parsed.hostname or ''
    if not host:
        result.add(MAX_SCORE, 'no valid host name found')
        return result

    if malformed:
        result.add(1, 'malformed scheme (missing //)')
    if scheme == 'http':
        result.add(2, 'not encrypted (http instead of https)')
    if _is_ip(host):
        result.add(3, 'host is a raw IP address')
    if parsed.username is not None or '@' in parsed.netloc:
        result.add(3, 'userinfo (@) before the host can hide the real domain')
    if 'xn--' in host:
        result.add(2, 'punycode host (possible look-alike characters)')

    if not _is_ip(host):
        labels = host.split('.')
        if len(labels) > 4:
            result.add(1, 'unusually deep subdomain nesting')
        if host.count('-') >= 2:
            result.add(1, 'several hyphens in the host name')
        if labels[-1] in RISKY_TLDS:
            result.add(1, f'TLD .{labels[-1]} is frequently abused')
        if host.removeprefix('www.') in SHORTENERS:
            result.add(2, 'link shortener hides the destination')
        for brand, domains in BRANDS.items():
            if brand in host and not _owns_brand(host, domains):
                result.add(3, f'uses the brand name {brand} on an unrelated domain')
                break

    if any(w in host for w in SUSPICIOUS_WORDS):
        result.add(2, 'suspicious keyword in the host name')
    tail = (parsed.path + '?' + parsed.query).lower()
    if any(w in tail for w in SUSPICIOUS_WORDS):
        result.add(1, 'suspicious keyword in the path or query')
    if len(url) > 75:
        result.add(1, 'very long URL')
    try:
        port = parsed.port
    except ValueError:
        port = None
        result.add(1, 'invalid port')
    if port not in (None, 80, 443):
        result.add(1, f'non-standard port {port}')

    if not result.reasons:
        result.reasons.append('no rule matched')
    return result
