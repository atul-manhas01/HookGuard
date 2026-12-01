'''Email phishing rules. Each class is one switchable rule (see default_rules.json).

Header rules only run when the pasted text actually contains headers; a body-only paste is never
penalised for "missing" headers. Link analysis (running the URL rules over every link) is done by
the engine, not here.
'''
from __future__ import annotations

import base64
import binascii
import functools
import re
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar

from .base import Finding, Rule, RuleSettings, ScanContext, register, safe_text
from .brands import tokenize
from .email_parse import domain_of
from .urlinfo import parse_url, registrable_domain

_DISPLAY_ADDR = re.compile(r'[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)')
_TEXT_URL_IN_LABEL = re.compile(r'(?i)(?:https?://|www\.)([a-z0-9.-]+\.[a-z]{2,24})')
_TEXT_IS_DOMAIN = re.compile(r'(?i)^([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24})(?::\d+)?(?:[/?#]\S*)?$')
_URL_ANY = re.compile(r'(?i)\b(?:https?://|www\.)\S+')
_DATA_IMAGE = re.compile(r'(?i)data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+')
_ENTITY_RUN = re.compile(r'(?:&#[xX]?[0-9a-fA-F]+;){12,}')
_PERCENT_RUN = re.compile(r'(?:%[0-9a-fA-F]{2}){12,}')
_SCRIPT_DECODERS = re.compile(r'(?i)\b(?:atob|unescape)\s*\(|fromCharCode')
_BIDI = '\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069'
_DECODED_MARKERS = ('http://', 'https://', '<script', 'powershell', 'cmd.exe', 'eval(',
                    'function(', 'document.', 'mshta', 'wscript', 'frombase64string')
# words that may accompany a brand in a display name without making it a real person's name
_GENERIC_NAME_WORDS = frozenset({
    'team', 'service', 'services', 'security', 'support', 'noreply', 'no', 'reply', 'notification',
    'notifications', 'alert', 'alerts', 'customer', 'care', 'billing', 'accounts', 'account',
    'online', 'banking', 'official', 'update', 'updates', 'inc', 'ltd', 'corp', 'help', 'desk',
    'helpdesk', 'center', 'centre', 'verification', 'verify', 'admin', 'info', 'mail', 'the',
    'department', 'dept', 'staff', 'fraud', 'prevention', 'payments', 'payment', 'order', 'orders',
})


def _alternation(phrases: tuple[str, ...]) -> str:
    '''Regex alternation of phrases, whitespace tolerant, longest first (so "sir or madam" wins
    over "sir"). Returns '' for an empty list.'''
    parts = [r'\s+'.join(re.escape(w) for w in p.split())
             for p in sorted(phrases, key=len, reverse=True) if p.strip()]
    return '|'.join(parts)


@functools.lru_cache(maxsize=32)
def _phrase_regex(phrases: tuple[str, ...]) -> re.Pattern | None:
    '''One compiled, whole-word, case-insensitive regex for a list of phrases.'''
    alt = _alternation(phrases)
    if not alt:
        return None
    return re.compile(r'(?<![A-Za-z0-9])(?:' + alt + r')(?![A-Za-z0-9])', re.IGNORECASE)


@functools.lru_cache(maxsize=8)
def _greeting_regex(greetings: tuple[str, ...], names: tuple[str, ...]) -> re.Pattern | None:
    g, n = _alternation(greetings), _alternation(names)
    if not g or not n:
        return None
    return re.compile(r'(?<![A-Za-z0-9])(?:' + g + r')[\s,]+(?:valued\s+|esteemed\s+)?(?:' + n
                      + r')(?![A-Za-z0-9])', re.IGNORECASE)


def _same_org(a: str, b: str, relaxed: bool = True) -> bool:
    if not relaxed:
        return a == b
    return registrable_domain(a) == registrable_domain(b)


@register
class AuthResults(Rule):
    id = 'email.auth_results'
    name = 'SPF / DKIM / DMARC'
    category = 'email'
    description = 'Sender-authentication results recorded by the receiving mail server.'
    params_schema: ClassVar[Mapping[str, Any]] = {'spf_fail_points': float, 'dkim_fail_points': float, 'softfail_points': float,
                     'misaligned_points': float, 'missing_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e, p = ctx.email, s.params
        if e is None or not e.has_headers:
            return []
        a = e.auth
        if not a.present:
            return [self.finding(
                s, 'auth.missing', 'No sender authentication results',
                'The headers contain no SPF/DKIM/DMARC results, so the sender could not be '
                'verified here. (Paste the full original message source for a proper check.)',
                p['missing_points'])]
        out: list[Finding] = []
        if a.dmarc == 'fail':
            out.append(self.finding(s, 'auth.fail', 'DMARC failure',
                                    'The message failed DMARC: the visible From address is not '
                                    'authorised by the domain owner.', group='auth'))
        if a.spf in ('fail', 'permerror'):
            out.append(self.finding(s, 'auth.fail', 'SPF failure',
                                    'The sending server is not allowed to send mail for the '
                                    'envelope domain (SPF ' + a.spf + ').',
                                    p['spf_fail_points'], group='auth'))
        elif a.spf == 'softfail':
            out.append(self.finding(s, 'auth.softfail', 'SPF soft-fail',
                                    'The sending server is probably not authorised (SPF softfail).',
                                    p['softfail_points'], group='auth'))
        results = [r for r, _ in a.dkim]
        if results and 'pass' not in results and any(r in ('fail', 'permerror') for r in results):
            out.append(self.finding(s, 'auth.fail', 'DKIM failure',
                                    'The message signature (DKIM) is invalid, so the content or '
                                    'sender may have been altered or forged.',
                                    p['dkim_fail_points'], group='auth'))
        # our own alignment check, only when DMARC did not already pass
        if a.dmarc != 'pass' and e.from_domain and e.return_path_domain:
            dkim_aligned = any(r == 'pass' and d and _same_org(d, e.from_domain) for r, d in a.dkim)
            if not dkim_aligned and not _same_org(e.return_path_domain, e.from_domain):
                out.append(self.finding(
                    s, 'auth.misaligned', 'Sender domains do not align',
                    f'The visible From domain ({safe_text(e.from_domain)}) differs from the '
                    f'envelope sender domain ({safe_text(e.return_path_domain)}) and no matching '
                    'DKIM signature vouches for it.', p['misaligned_points']))
        return out


@register
class ReplyToMismatch(Rule):
    id = 'email.reply_to_mismatch'
    name = 'Reply-To mismatch'
    category = 'email'
    description = 'Replies would go to a different domain than the sender.'
    params_schema: ClassVar[Mapping[str, Any]] = {'relaxed': bool}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e = ctx.email
        if e is None or not e.has_headers or not e.from_domain:
            return []
        for addr in e.reply_to:
            dom = domain_of(addr)
            if dom and not _same_org(dom, e.from_domain, s.params['relaxed']):
                return [self.finding(
                    s, 'reply_to.mismatch', 'Reply-To differs from From',
                    f'The message appears to come from {safe_text(e.from_domain)} but replies '
                    f'would be sent to {safe_text(dom)}.', evidence=addr)]
        return []


@register
class ReceivedHeaders(Rule):
    id = 'email.received_headers'
    name = 'Received headers'
    category = 'email'
    description = 'Missing, malformed or future-dated Received headers.'
    params_schema: ClassVar[Mapping[str, Any]] = {'max_future_days': int}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e = ctx.email
        if e is None or not e.has_headers:
            return []
        if not e.received:
            return [self.finding(s, 'received.missing', 'No Received headers',
                                 'Mail that travelled through real servers always has Received '
                                 'headers; this message has none (or the headers were removed).')]
        bad, future = 0, 0
        limit = datetime.now(timezone.utc) + timedelta(days=s.params['max_future_days'])
        for rec in e.received[:30]:
            stamp = rec.rpartition(';')[2].strip()
            has_by = re.search(r'(?:^|\s)by\s+\S+', rec, re.IGNORECASE)
            try:
                when = parsedate_to_datetime(stamp)
            except (TypeError, ValueError, IndexError):
                when = None
            if not has_by or ';' not in rec or when is None:
                bad += 1
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when > limit:
                future += 1
        out = []
        if bad:
            out.append(self.finding(s, 'received.malformed', 'Malformed Received header',
                                    f'{bad} Received header(s) are missing the "by" server or a '
                                    'valid timestamp, which real mail servers always add.'))
        if future:
            out.append(self.finding(s, 'received.future', 'Received header dated in the future',
                                    'A Received timestamp is in the future, which points to '
                                    'forged or hand-made headers.'))
        return out


@register
class DomainAge(Rule):
    id = 'email.domain_age'
    name = 'Newly registered sender domain'
    category = 'email'
    description = 'Sender domain was registered recently (needs network.domain_age).'
    uses_network = True
    params_schema: ClassVar[Mapping[str, Any]] = {'min_age_days': int, 'very_new_days': int, 'very_new_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e, p = ctx.email, s.params
        if e is None or not e.from_domain or not ctx.may_use_network('domain_age'):
            return []
        dom = registrable_domain(e.from_domain)
        if dom in ctx.cfg.set_of('free_email_providers') or ctx.brands.owner_of(dom):
            return []  # well-known domains are not worth a lookup (and a lookup leaks the name)
        age = ctx.net.domain_age_days(dom)
        if age is None:
            return []
        if age < p['very_new_days']:
            return [self.finding(s, 'domain_age.very_new', 'Sender domain registered days ago',
                                 f'{safe_text(dom)} was registered only {age} day(s) ago.',
                                 p['very_new_points'], evidence=dom)]
        if age < p['min_age_days']:
            return [self.finding(s, 'domain_age.new', 'Newly registered sender domain',
                                 f'{safe_text(dom)} was registered {age} days ago (threshold '
                                 f'{p["min_age_days"]}).', evidence=dom)]
        return []


@register
class SenderSpoof(Rule):
    id = 'email.sender_spoof'
    has_strong_signals = True
    name = 'Sender impersonation'
    category = 'email'
    description = 'Free mailbox posing as a company, or a display name that lies about the sender.'
    params_schema: ClassVar[Mapping[str, Any]] = {'display_address_points': float, 'brand_display_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e, p = ctx.email, s.params
        if e is None or not e.has_headers or not e.from_domain:
            return []
        name = e.from_name.strip()
        if not name:
            return []
        reg = registrable_domain(e.from_domain)
        free = reg in ctx.cfg.set_of('free_email_providers')
        out: list[Finding] = []

        m = _DISPLAY_ADDR.search(name)
        if m and registrable_domain(m.group(1).lower()) != reg:
            out.append(self.finding(
                s, 'spoof.display_address', 'Display name shows a different address',
                f'The display name contains "{safe_text(m.group(0))}" but the message really comes '
                f'from {safe_text(e.from_addr)}. Mail apps often show only the display name.',
                p['display_address_points'], strong=True, group='sender_spoof', evidence=name))

        low_tokens = ' '.join(tokenize(name))
        if free:
            titles = [t for t in ctx.cfg.list('impersonation_titles')
                      if re.search(r'(?<![a-z0-9])' + re.escape(t.lower()) + r'(?![a-z0-9])',
                                   low_tokens)]
            if titles:
                out.append(self.finding(
                    s, 'spoof.free_provider_title', 'Free mailbox posing as a company',
                    f'The sender uses a free mailbox ({safe_text(reg)}) but the display name '
                    f'claims an official role or team ("{safe_text(titles[0])}"). Real companies '
                    'write from their own domain.', strong=True, group='sender_spoof',
                    evidence=name))

        hits = ctx.brands.find(name, host=e.from_domain)
        if hits:
            rest = set(tokenize(name)) - set(hits[0].brand.keywords) - _GENERIC_NAME_WORDS
            rest -= {t for t in tokenize(name) if hits[0].token == t}
            if not rest:  # the name is just the brand plus generic words, not a person's name
                out.append(self.finding(
                    s, 'spoof.brand_display', 'Brand name in display name',
                    f'The display name says "{safe_text(name)}" but the sender domain '
                    f'({safe_text(e.from_domain)}) does not belong to {hits[0].brand.name}.',
                    p['brand_display_points'], group='sender_spoof', evidence=name))
        return out


@register
class Urgency(Rule):
    id = 'email.urgency'
    name = 'Urgency keywords'
    category = 'email'
    description = 'Pressure phrases such as "Immediate Action" or "Account Suspended".'
    params_schema: ClassVar[Mapping[str, Any]] = {'max_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e = ctx.email
        if e is None:
            return []
        rx = _phrase_regex(ctx.cfg.list('urgency_phrases'))
        if rx is None:
            return []
        found = sorted({' '.join(m.group(0).lower().split()) for m in rx.finditer(
            e.subject + '\n' + e.visible_text)})
        if not found:
            return []
        pts = min(s.params['max_points'], s.points * len(found))
        shown = ', '.join(f'"{safe_text(f, 40)}"' for f in found[:5])
        return [self.finding(s, 'urgency.keywords', 'Urgency language',
                             f'The message uses pressure phrases: {shown}. Phishing tries to '
                             'rush you into acting before you think.', pts)]


@register
class GenericGreeting(Rule):
    id = 'email.generic_greeting'
    name = 'Generic greeting'
    category = 'email'
    description = '"Dear Customer" / "Dear User" instead of your name.'
    params_schema: ClassVar[Mapping[str, Any]] = {}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e = ctx.email
        if e is None:
            return []
        rx = _greeting_regex(ctx.cfg.list('greeting_words'), ctx.cfg.list('generic_greeting_names'))
        if rx is None:
            return []
        m = rx.search(e.visible_text.lstrip()[:800])
        if not m:
            return []
        return [self.finding(s, 'greeting.generic', 'Generic greeting',
                             f'The message opens with "{safe_text(" ".join(m.group(0).split()), 40)}" '
                             'instead of your name; mass phishing does not know who you are.',
                             evidence=m.group(0))]


@register
class LinkMismatch(Rule):
    id = 'email.link_mismatch'
    has_strong_signals = True
    name = 'Link text vs destination'
    category = 'email'
    description = 'The visible link text shows one address but the link goes to another.'
    params_schema: ClassVar[Mapping[str, Any]] = {'brand_text_points': float, 'dangerous_href_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e, p = ctx.email, s.params
        if e is None:
            return []
        out: list[Finding] = []
        for link in e.links:
            if link.source != 'html':
                continue
            href = link.href.strip()
            low = href.lower()
            if low.startswith(('javascript:', 'vbscript:', 'data:')):
                out.append(self.finding(
                    s, 'link_mismatch.dangerous_href', 'Script link',
                    'A link runs a script or embedded content instead of opening a website.',
                    p['dangerous_href_points'], group='link_mismatch', evidence=href))
                continue
            if not link.text or low.startswith(('mailto:', 'tel:', '#', 'cid:')):
                continue
            text = link.text.strip().strip('<>[]()"\' ')
            m = _TEXT_URL_IN_LABEL.search(text) or _TEXT_IS_DOMAIN.match(text)
            if not m:
                continue
            shown = m.group(1).lower()
            dest = parse_url(href)
            if not dest.host or _same_org(shown, dest.host):
                continue
            owner = ctx.brands.owner_of(shown)
            detail = (f'The link is labelled "{safe_text(link.text, 60)}" but actually goes to '
                      f'"{safe_text(dest.host)}".')
            if owner and ctx.brands.owner_of(dest.host) is not owner:
                out.append(self.finding(
                    s, 'link_mismatch.text_vs_href', 'Link pretends to be ' + owner.name,
                    detail + f' {owner.name} does not own that destination.',
                    p['brand_text_points'], strong=True, group='link_mismatch', evidence=href))
            else:
                out.append(self.finding(s, 'link_mismatch.text_vs_href',
                                        'Mismatched link text and destination', detail,
                                        group='link_mismatch', evidence=href))
            if len(out) >= 3:
                break
        return out


@register
class HtmlForm(Rule):
    id = 'email.html_form'
    name = 'Embedded form'
    category = 'email'
    description = 'A form (especially a password field) embedded in the email.'
    params_schema: ClassVar[Mapping[str, Any]] = {'password_field_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e = ctx.email
        if e is None:
            return []
        if e.password_inputs or any(f.has_password for f in e.forms):
            return [self.finding(s, 'form.credentials', 'Embedded login form',
                                 'The email contains a password field. Legitimate companies never '
                                 'ask for a password inside an email.',
                                 s.params['password_field_points'])]
        if e.forms:
            return [self.finding(s, 'form.present', 'Embedded form',
                                 'The email contains an HTML form that would send what you type '
                                 'to whatever address it names.')]
        return []


@register
class Attachments(Rule):
    id = 'email.attachments'
    has_strong_signals = True
    name = 'Attachment safety'
    category = 'email'
    description = 'Executable/script attachments and disguised file names.'
    params_schema: ClassVar[Mapping[str, Any]] = {'executable_floor': (str, type(None)), 'disguised_points': float,
                     'macro_points': float, 'html_points': float}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e, p = ctx.email, s.params
        if e is None:
            return []
        dang = ctx.cfg.set_of('dangerous_extensions')
        decoy = ctx.cfg.set_of('decoy_extensions')
        macro = ctx.cfg.set_of('macro_extensions')
        htmlx = ctx.cfg.set_of('html_attachment_extensions')
        out: list[Finding] = []
        for att in e.attachments:
            if not att.filename:
                continue
            name = att.filename
            parts = name.strip().rstrip('. ').lower().split('.')  # Windows ignores trailing . and space
            ext = parts[-1].strip() if len(parts) > 1 else ''
            shown = safe_text(name, 60)
            if any(c in name for c in _BIDI):
                out.append(self.finding(
                    s, 'attachment.rtlo', 'Attachment name uses a text-direction trick',
                    f'The file name "{shown}" contains a hidden right-to-left control character '
                    'that makes the real extension look like something harmless.',
                    p['disguised_points'], strong=True, group='attachment', evidence=name))
            elif ext in dang and len(parts) >= 3 and any(x.strip() in decoy for x in parts[1:-1]):
                out.append(self.finding(
                    s, 'attachment.double_extension', 'Double file extension',
                    f'"{shown}" looks like a document but is really a .{ext} program.',
                    p['disguised_points'], strong=True, group='attachment', evidence=name))
            elif ext not in dang and (att.head.startswith(b'MZ') or att.head.startswith(b'\x7fELF')):
                out.append(self.finding(
                    s, 'attachment.disguised_executable', 'Executable hiding under a harmless name',
                    f'"{shown}" claims to be a .{ext or "?"} file but its contents are a Windows '
                    'or Linux program.', p['disguised_points'], strong=True, group='attachment',
                    evidence=name))
            elif ext in dang:
                out.append(self.finding(
                    s, 'attachment.executable', 'Executable attachment',
                    f'"{shown}" is a .{ext} file, which can run code when opened.',
                    floor=p['executable_floor'], group='attachment', evidence=name))
            elif ext in macro:
                out.append(self.finding(
                    s, 'attachment.macro', 'Macro-enabled document',
                    f'"{shown}" can contain macros, a common way to deliver malware.',
                    p['macro_points'], group='attachment', evidence=name))
            elif ext in htmlx:
                out.append(self.finding(
                    s, 'attachment.html', 'HTML attachment',
                    f'"{shown}" is a web page file; attackers use these to show fake login pages '
                    'from your own computer.', p['html_points'], group='attachment',
                    evidence=name))
        return out


@functools.lru_cache(maxsize=8)
def _b64_regex(min_len: int) -> re.Pattern:
    return re.compile(r'(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{' + str(int(min_len)) + r',}={0,2}(?![A-Za-z0-9+/=])')


@functools.lru_cache(maxsize=8)
def _hex_regex(n: int) -> re.Pattern:
    return re.compile(r'(?:\\x[0-9a-fA-F]{2}){' + str(int(n)) + r',}')


def _decode_verdict(chunk: str) -> str | None:
    '''Return a short reason when a base64 blob decodes to something script/executable-like.'''
    try:
        raw = base64.b64decode(chunk + '=' * (-len(chunk) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    if raw.startswith(b'MZ'):
        return 'a Windows executable'
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / len(raw)
    if printable >= 0.9:
        text = raw.decode('latin-1').lower()
        for marker in _DECODED_MARKERS:
            if marker in text:
                return f'text containing "{marker}"'
    return None


@register
class EncodedContent(Rule):
    id = 'email.encoded_content'
    name = 'Base64 / hex encoded content'
    category = 'email'
    description = 'Encoded blobs in the body, a common way to hide payloads.'
    params_schema: ClassVar[Mapping[str, Any]] = {'min_base64_length': int, 'decoded_suspicious_points': float,
                     'min_hex_escapes': int}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:
        e, p = ctx.email, s.params
        if e is None:
            return []
        src = _DATA_IMAGE.sub(' ', e.visible_text + '\n' + e.html_body)  # inline images are normal
        scripts = e.html_body if _SCRIPT_DECODERS.search(e.html_body) else ''
        src = _URL_ANY.sub(' ', src)  # tracking tokens inside URLs are not payloads
        out: list[Finding] = []
        if scripts:
            out.append(self.finding(s, 'encoded.script_decoder', 'Script that decodes hidden data',
                                    'The HTML contains atob()/unescape()/fromCharCode, which '
                                    'scripts use to unpack hidden content.',
                                    p['decoded_suspicious_points'], group='encoded'))
        blob_seen, payload_found, checked = False, False, 0
        for m in _b64_regex(p['min_base64_length']).finditer(src):
            chunk = m.group(0)
            if not (any(c.islower() for c in chunk) and any(c.isupper() for c in chunk)):
                continue  # random base64 mixes cases; a long plain word or constant does not
            checked += 1
            why = _decode_verdict(chunk)
            if why:
                out.append(self.finding(s, 'encoded.base64_payload', 'Hidden payload in base64',
                                        f'A base64 block in the message decodes to {why}.',
                                        p['decoded_suspicious_points'], group='encoded'))
                payload_found = True
                break
            blob_seen = True
            if checked >= 5:  # bound the work on pathological input
                break
        if blob_seen and not payload_found:
            out.append(self.finding(s, 'encoded.base64', 'Base64 block in the body',
                                    'The message contains a long base64-encoded block, which '
                                    'legitimate mail rarely shows in the visible text.',
                                    group='encoded'))
        if _hex_regex(p['min_hex_escapes']).search(src) or _ENTITY_RUN.search(src) \
                or _PERCENT_RUN.search(src):
            out.append(self.finding(s, 'encoded.hex', 'Hex or entity-encoded text',
                                    'The message contains long runs of \\x, %XX or &#NN; '
                                    'characters, used to hide words from filters.',
                                    group='encoded'))
        return out
