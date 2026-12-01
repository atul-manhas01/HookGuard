'''URL phishing rules. Each class is one switchable rule (see default_rules.json).

All rules are pure functions of the parsed URL and the config, so they are fast and safe to run
in any order. Only ``url.https_mismatch`` can touch the network, and only when the config allows.
'''
from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from typing import Any, ClassVar

from .base import Finding, Rule, RuleSettings, ScanContext, register, safe_text
from .brands import tokenize
from .idn import INVISIBLE, analyze_label
from .urlinfo import UrlInfo

_DOMAINISH = re.compile(r'[a-z0-9-]+\.[a-z]{2,}')


def _host_text(u: UrlInfo) -> str:
    '''Host without its public suffix, so ".com" / ".co.uk" never count as brand text.'''
    if u.suffix and u.host.endswith('.' + u.suffix):
        return u.host[: -(len(u.suffix) + 1)]
    return u.host


def _matched_words(text: str, words: tuple[str, ...]) -> list[str]:
    tokens = tokenize(text)
    return sorted({w for w in words if any(w in tok for tok in tokens)})


def _brand_note(hit) -> str:
    return {'exact': 'uses', 'substring': 'contains', 'leet': 'imitates (look-alike digits in)',
            'typo': 'imitates (one-character change of)'}[hit.kind]


@register
class Homograph(Rule):
    id = 'url.homograph'
    has_strong_signals = True
    name = 'IDN homograph attack'
    category = 'url'
    description = 'Look-alike letters from other alphabets (e.g. Cyrillic "a" for Latin "a").'
    params_schema: ClassVar[Mapping[str, Any]] = {'lookalike_points': float, 'invisible_points': float,
                     'invalid_punycode_points': float, 'idn_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u, p = ctx.url, s.params
        if u is None or u.is_ip:
            return []
        out: list[Finding] = []
        native = bool(u.labels) and not u.labels[-1].isascii()  # e.g. .рф: a native-script domain
        if u.punycode_invalid:
            out.append(self.finding(s, 'homograph.bad_punycode', 'Malformed punycode',
                                    'An "xn--" part of the domain cannot be decoded, which is how '
                                    'some look-alike domains are disguised.',
                                    p['invalid_punycode_points'], group='homograph',
                                    evidence=u.host_ascii))
        benign_idn = False
        for label in u.labels:
            la = analyze_label(label)
            if la.invisible:
                out.append(self.finding(s, 'homograph.invisible', 'Invisible characters in domain',
                                        'The domain contains zero-width characters that are '
                                        'invisible in an address bar.', p['invisible_points'],
                                        group='homograph', evidence=label))
            if not la.non_ascii:
                continue
            hits = ctx.brands.find(la.skeleton, host=u.host) if la.skeleton_is_ascii else []
            shown = f'{label} (written as {u.host_ascii.split(".")[u.labels.index(label)]})' \
                if u.host_ascii != u.host else label
            if la.mixed_script:
                scripts = ', '.join(sorted(x.title() for x in la.scripts))
                out.append(self.finding(
                    s, 'homograph.mixed_script', 'Homograph: mixed alphabets',
                    f'The domain part "{safe_text(shown)}" mixes {scripts} letters. Real sites '
                    'almost never do this; attackers do it to imitate another address.',
                    strong=True, group='homograph', evidence=u.host))
            elif hits:
                out.append(self.finding(
                    s, 'homograph.brand_lookalike', 'Homograph: imitates a brand',
                    f'After mapping look-alike characters, "{safe_text(label)}" reads as '
                    f'{hits[0].brand.name}, but the domain does not belong to {hits[0].brand.name}.',
                    strong=True, group='homograph', evidence=u.host))
            elif la.whole_script_lookalike and not native:
                out.append(self.finding(
                    s, 'homograph.lookalike', 'Look-alike letters',
                    f'Every letter of "{safe_text(label)}" is borrowed from another alphabet but '
                    f'looks like Latin "{la.skeleton}".', p['lookalike_points'],
                    group='homograph', evidence=u.host))
            else:
                benign_idn = True
        if benign_idn and not out:
            out.append(self.finding(s, 'homograph.idn', 'Internationalised domain name',
                                    'The domain uses non-ASCII characters. Usually harmless, but '
                                    'check it is the address you expect.', p['idn_points'],
                                    group='homograph', evidence=u.host))
        return out


@register
class SubdomainSpoof(Rule):
    id = 'url.subdomain_spoof'
    has_strong_signals = True
    name = 'Subdomain spoofing'
    category = 'url'
    description = 'Brand name placed in the subdomain of an unrelated domain.'
    params_schema: ClassVar[Mapping[str, Any]] = {}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or u.is_ip or not u.subdomain:
            return []
        hits = ctx.brands.find(u.subdomain, host=u.host)
        if not hits:
            return []
        brand = hits[0].brand.name
        shared = u.registrable in ctx.cfg.set_of('shared_hosting_suffixes')
        detail = (f'"{brand}" appears in the subdomain "{safe_text(u.subdomain)}", but the real '
                  f'domain is "{safe_text(u.registrable)}", which does not belong to {brand}. '
                  'Everything left of the real domain is chosen by whoever owns it.')
        if shared:
            return [self.finding(s, 'subdomain.brand_on_shared_host',
                                 'Brand name on a shared hosting platform',
                                 detail + ' This is a free-hosting platform, so it may also be a '
                                 'legitimate project page.', max(s.points - 1, 0), group='brand',
                                 evidence=u.host)]
        return [self.finding(s, 'subdomain.brand', 'Subdomain spoofing', detail,
                             group='brand', strong=True, evidence=u.host)]


@register
class SuspiciousTld(Rule):
    id = 'url.suspicious_tld'
    name = 'Suspicious TLD'
    category = 'url'
    description = 'Top-level domain frequently abused for phishing.'
    params_schema: ClassVar[Mapping[str, Any]] = {'points_with_brand': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or u.is_ip or not u.labels:
            return []
        tld = u.labels[-1]
        if tld not in ctx.cfg.set_of('risky_tlds'):
            return []
        if ctx.brands.find(_host_text(u), host=u.host):
            return [self.finding(s, 'tld.with_brand', 'Suspicious TLD with a brand keyword',
                                 f'.{tld} is frequently abused for phishing and the domain also '
                                 'uses a well-known brand name.', s.params['points_with_brand'],
                                 evidence=u.host)]
        return [self.finding(s, 'tld.risky', 'Suspicious TLD',
                             f'.{tld} is a top-level domain that is frequently abused for '
                             'phishing.', evidence=u.host)]


@register
class UrlLength(Rule):
    id = 'url.length'
    name = 'URL length'
    category = 'url'
    description = 'Unusually long URL.'
    params_schema: ClassVar[Mapping[str, Any]] = {'max_length': int, 'long_length': int, 'long_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u, p = ctx.url, s.params
        if u is None or u.length <= p['max_length']:
            return []
        very = u.length > p['long_length']
        return [self.finding(s, 'length.long' if very else 'length.over_limit',
                             'Very long URL' if very else 'Long URL',
                             f'The URL is {u.length} characters (limit {p["max_length"]}). Long '
                             'addresses are used to bury the real destination.',
                             p['long_points'] if very else None)]


@register
class SpecialChars(Rule):
    id = 'url.special_chars'
    has_strong_signals = True
    name = 'Special characters in domain'
    category = 'url'
    description = 'Excess hyphens/underscores in the domain, or an @ that hides the real host.'
    params_schema: ClassVar[Mapping[str, Any]] = {'hyphen_threshold': int, 'underscore_threshold': int,
                     'userinfo_points': float, 'userinfo_domain_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u, p = ctx.url, s.params
        if u is None:
            return []
        out: list[Finding] = []
        if not u.is_ip and u.host:
            hy, un = u.host.count('-'), u.host.count('_')
            if hy >= p['hyphen_threshold']:
                out.append(self.finding(s, 'special.hyphens', 'Many hyphens in domain',
                                        f'The domain contains {hy} hyphens. Phishing domains '
                                        'often chain words together with hyphens.',
                                        evidence=u.host))
            if un >= p['underscore_threshold']:
                out.append(self.finding(s, 'special.underscore', 'Underscore in domain',
                                        f'The domain contains {un} underscore(s), which real '
                                        'host names do not use.', evidence=u.host))
        if u.userinfo is not None:
            low = u.userinfo.lower()
            if _DOMAINISH.search(low) or 'http' in low:
                out.append(self.finding(
                    s, 'special.userinfo_domain', 'Fake domain before @',
                    f'Text that looks like a website ("{safe_text(u.userinfo)}") appears before an '
                    f'@ sign. Browsers ignore it and go to "{safe_text(u.host)}" instead.',
                    p['userinfo_domain_points'], strong=True, evidence=u.raw))
            else:
                out.append(self.finding(s, 'special.userinfo', '@ in the address',
                                        'Text before an @ sign is sent as a login name and can '
                                        'make the real destination look different.',
                                        p['userinfo_points'], evidence=u.raw))
        return out


@register
class IpAddress(Rule):
    id = 'url.ip_address'
    name = 'IP address instead of domain'
    category = 'url'
    description = 'Raw IP address, including decimal/hex/octal disguises.'
    params_schema: ClassVar[Mapping[str, Any]] = {'obfuscated_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or not u.is_ip:
            return []
        if u.ip_obfuscated:
            return [self.finding(s, 'ip.obfuscated', 'Disguised IP address',
                                 f'The host "{safe_text(u.host)}" is an IP address ({u.ip}) '
                                 'written in a disguised form (decimal, hex or octal).',
                                 s.params['obfuscated_points'], evidence=u.host)]
        return [self.finding(s, 'ip.raw', 'IP address instead of a domain',
                             f'The link goes to the raw IP address {u.ip}. Legitimate services '
                             'use domain names.', evidence=u.host)]


@register
class HttpsMismatch(Rule):
    id = 'url.https_mismatch'
    name = 'HTTPS mismatch'
    category = 'url'
    description = 'Claims HTTPS but shows signs of a bad certificate or a fake "https" label.'
    uses_network = True  # the optional certificate probe waits on the network
    params_schema: ClassVar[Mapping[str, Any]] = {'fake_https_token_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or not u.host:
            return []
        out: list[Finding] = []
        if not u.is_ip and ({'https', 'http'} & set(tokenize(u.host))):
            out.append(self.finding(
                s, 'https.fake_token', 'Fake "https" inside the domain',
                'The word "https" is part of the domain name itself, a trick that makes an '
                'insecure or malicious address look secure.', s.params['fake_https_token_points'],
                evidence=u.host))
        if u.scheme == 'https' and ctx.may_use_network('tls_probe'):
            status = ctx.net.tls_status(u.host_ascii, u.port or 443)
            if status.problem:
                label = {'expired': 'expired', 'self_signed': 'self-signed',
                         'hostname_mismatch': 'issued for a different name',
                         'untrusted': 'not trusted'}.get(status.problem, status.problem)
                out.append(self.finding(
                    s, f'https.cert_{status.problem}', 'Invalid HTTPS certificate',
                    f'The link says https:// but the site\'s certificate is {label}. Legitimate '
                    'sites keep valid certificates.', evidence=u.host))
        return out


@register
class KeywordInjection(Rule):
    id = 'url.keyword_injection'
    name = 'Keyword injection'
    category = 'url'
    description = 'Brand name combined with words such as login, verify, update, secure, account.'
    params_schema: ClassVar[Mapping[str, Any]] = {'words_only_host_points': float, 'words_only_path_points': float,
                     'brand_path_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u, p = ctx.url, s.params
        if u is None or not u.host or ctx.brands.owner_of(u.host):
            return []  # a brand's own domains may use these words freely
        words = ctx.cfg.list('suspicious_words')
        host_words = [] if u.is_ip else _matched_words(_host_text(u), words)
        path_words = _matched_words(u.path + ' ' + u.query, words)
        if not host_words and not path_words:
            return []
        all_words = ', '.join(sorted(set(host_words + path_words)))
        brand_hits = [] if u.is_ip else ctx.brands.find(_host_text(u), host=u.host)
        if brand_hits:
            h = brand_hits[0]
            return [self.finding(
                s, 'keyword.brand_words', 'Brand + sensitive keyword',
                f'The domain {_brand_note(h)} the brand "{h.brand.name}" together with '
                f'"{all_words}", a classic phishing pattern, but the domain does not belong to '
                f'{h.brand.name}.', group='brand', evidence=u.host)]
        path_brand = ctx.brands.find(u.path + ' ' + u.query, host=u.host)
        if path_brand:
            return [self.finding(
                s, 'keyword.brand_in_path', 'Brand + keyword in the path',
                f'The path mentions "{path_brand[0].brand.name}" and "{all_words}" on a domain '
                f'("{safe_text(u.registrable)}") that does not belong to the brand.',
                p['brand_path_points'], group='brand', evidence=u.raw)]
        if host_words:
            return [self.finding(s, 'keyword.words_host', 'Sensitive keyword in domain',
                                 f'The domain contains "{all_words}", words attackers use to '
                                 'sound official.', p['words_only_host_points'], group='words',
                                 evidence=u.host)]
        return [self.finding(s, 'keyword.words_path', 'Sensitive keyword in path',
                             f'The path contains "{all_words}".', p['words_only_path_points'],
                             group='words', evidence=u.path)]


@register
class Shortener(Rule):
    id = 'url.shortener'
    name = 'URL shortener'
    category = 'url'
    description = 'Link shortener hides the destination (expanded by the engine when allowed).'
    params_schema: ClassVar[Mapping[str, Any]] = {'expand': bool}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or u.is_ip or u.registrable not in ctx.cfg.set_of('shorteners'):
            return []
        return [self.finding(s, 'shortener.link', 'URL shortener',
                             f'{safe_text(u.registrable)} is a link shortener, so the real '
                             'destination is hidden until the link is followed.',
                             evidence=u.host)]


@register
class BrandLookalike(Rule):
    id = 'url.brand_lookalike'
    name = 'Brand on unrelated domain'
    category = 'url'
    description = 'Brand name (or a typo/digit-swap of it) on a domain the brand does not own.'
    params_schema: ClassVar[Mapping[str, Any]] = {}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or u.is_ip or not u.host:
            return []
        hits = ctx.brands.find(_host_text(u), host=u.host)
        if not hits:
            return []
        h = hits[0]
        return [self.finding(
            s, 'brand.unrelated_domain', 'Brand on an unrelated domain',
            f'The domain {_brand_note(h)} "{h.brand.name}" but "{safe_text(u.registrable)}" is not '
            f'a {h.brand.name} domain.', group='brand', evidence=u.host)]


@register
class Transport(Rule):
    id = 'url.transport'
    name = 'Transport and scheme'
    category = 'url'
    description = 'Unencrypted http, malformed scheme, odd port or a script-style scheme.'
    params_schema: ClassVar[Mapping[str, Any]] = {'malformed_scheme_points': float, 'odd_port_points': float,
                     'invalid_port_points': float, 'dangerous_scheme_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u, p = ctx.url, s.params
        if u is None:
            return []
        out: list[Finding] = []
        if u.scheme_other in ('javascript', 'data', 'vbscript', 'blob', 'file'):
            out.append(self.finding(s, 'transport.script_scheme', 'Script-style link',
                                    f'The "{u.scheme_other}:" scheme runs code or opens local '
                                    'content instead of loading a website.',
                                    p['dangerous_scheme_points'], evidence=u.raw))
        if u.malformed_scheme:
            out.append(self.finding(s, 'transport.malformed', 'Malformed scheme',
                                    'The address is missing the // after the scheme.',
                                    p['malformed_scheme_points'], evidence=u.raw))
        if u.scheme == 'http' or u.scheme_other == 'ftp':
            out.append(self.finding(s, 'transport.insecure', 'Not encrypted',
                                    'The link does not use HTTPS, so anything typed on the page '
                                    'can be read or changed in transit.'))
        if u.port_invalid:
            out.append(self.finding(s, 'transport.bad_port', 'Invalid port',
                                    'The port number is not valid.', p['invalid_port_points']))
        elif u.port not in (None, 80, 443):
            out.append(self.finding(s, 'transport.odd_port', 'Non-standard port',
                                    f'The link uses port {u.port} instead of the normal 80/443.',
                                    p['odd_port_points']))
        return out


@register
class Structure(Rule):
    id = 'url.structure'
    name = 'Domain structure'
    category = 'url'
    description = 'Unusually deep subdomain nesting, or characters that cannot be in a domain.'
    params_schema: ClassVar[Mapping[str, Any]] = {
        'max_labels': int, 'invalid_host_points': float, 'invalid_host_floor': (str, type(None))}

    @staticmethod
    def _bad_host_chars(host: str) -> list[str]:
        '''Characters a real domain name never contains. Letters and digits of any alphabet are
        fine (internationalised names), as are combining marks, "-", "_" and ".". Zero-width
        characters are left to the homograph rule so they are not reported twice.'''
        bad = {ch for ch in host
               if not (ch.isalnum() or ch in '-_.' or unicodedata.category(ch).startswith('M')
                       or ch in INVISIBLE)}
        return sorted(bad)

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        u = ctx.url
        if u is None or u.is_ip or not u.host:
            return []
        out: list[Finding] = []
        bad = self._bad_host_chars(u.host)
        if bad:
            shown = ' '.join(f'U+{ord(ch):04X}' for ch in bad[:5])
            out.append(self.finding(
                s, 'structure.invalid_host', 'Invalid characters in domain',
                f'The domain contains characters that real domain names never use ({shown}). '
                'Browsers refuse such addresses; attackers use them to confuse filters.',
                s.params['invalid_host_points'], floor=s.params['invalid_host_floor'],
                evidence=u.host))
        if len(u.labels) > s.params['max_labels']:
            out.append(self.finding(
                s, 'structure.deep', 'Deeply nested subdomains',
                f'The domain has {len(u.labels)} parts. Long chains of subdomains '
                'push the real domain out of sight.', evidence=u.host))
        return out
