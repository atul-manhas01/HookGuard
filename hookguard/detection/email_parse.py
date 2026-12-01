'''Turn pasted text or a raw RFC 5322 message (.eml) into a structured ParsedEmail.

Everything here is tolerant: malformed headers, broken MIME, bad charsets and broken HTML produce
partial results instead of exceptions. Input is treated as hostile: sizes are capped by the
limits in the config and nothing is executed, rendered or fetched.
'''
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

_HEADER_MARKERS = {'from', 'received', 'return-path', 'authentication-results', 'message-id'}
_AR_SEG = re.compile(r'^(spf|dkim|dmarc)\s*=\s*([a-z]+)(.*)$', re.IGNORECASE | re.DOTALL)
_DKIM_D = re.compile(r'header\.(?:d|i)\s*=\s*"?(?:[^\s@";]*@)?([^\s";]+)', re.IGNORECASE)
_RECEIVED_SPF = re.compile(r'\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b',
                           re.IGNORECASE)
_TEXT_URL = re.compile(r'(?i)\b(?:https?://|www\.)[^\s<>"\'\)\]]+')
_LOOKS_HTML = re.compile(r'<\s*(?:html|body|a\s+href|div|table|p|form)\b', re.IGNORECASE)
_DOMAIN_OK = re.compile(r'^[a-z0-9.-]+\.[a-z0-9-]{2,}$')
_MAX_LINKS_COLLECTED = 500


@dataclass(frozen=True)
class Link:
    href: str
    text: str     # visible anchor text ('' for plain-text URLs)
    source: str   # 'html' or 'text'


@dataclass(frozen=True)
class FormInfo:
    action: str
    has_password: bool
    field_types: tuple[str, ...]


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int
    head: bytes   # first bytes, enough to recognise an executable disguised by its name


@dataclass(frozen=True)
class AuthInfo:
    present: bool
    spf: str | None
    dkim: tuple[tuple[str, str], ...]   # (result, signing domain)
    dmarc: str | None


@dataclass(frozen=True)
class ParsedEmail:
    raw_size: int
    has_headers: bool
    subject: str = ''
    from_name: str = ''
    from_addr: str = ''
    from_domain: str = ''
    reply_to: tuple[str, ...] = ()          # addresses
    return_path_domain: str = ''
    received: tuple[str, ...] = ()
    auth: AuthInfo = field(default_factory=lambda: AuthInfo(False, None, (), None))
    text_body: str = ''
    html_body: str = ''
    visible_text: str = ''
    links: tuple[Link, ...] = ()
    forms: tuple[FormInfo, ...] = ()
    password_inputs: int = 0
    attachments: tuple[Attachment, ...] = ()


def domain_of(address: str) -> str:
    '''Lower-cased domain of an email address, or '' when it does not look like one.'''
    dom = address.rpartition('@')[2].strip(' <>.\t').lower() if '@' in address else ''
    return dom if _DOMAIN_OK.match(dom) else ''


def parse_auth(auth_headers: list[str], received_spf: list[str]) -> AuthInfo:
    '''Read SPF/DKIM/DMARC verdicts that the RECEIVING server recorded. Only the topmost
    Authentication-Results header is used: lower ones may have been added by earlier hops, or
    forged by the sender, and RFC 8601 says the receiving server's header goes on top.'''
    spf = dmarc = None
    dkim: list[tuple[str, str]] = []
    present = False
    if auth_headers:
        present = True
        for seg in re.sub(r'\s+', ' ', auth_headers[0]).split(';'):
            m = _AR_SEG.match(seg.strip())
            if not m:
                continue
            method, result, rest = m.group(1).lower(), m.group(2).lower(), m.group(3)
            if method == 'spf' and spf is None:
                spf = result
            elif method == 'dmarc' and dmarc is None:
                dmarc = result
            elif method == 'dkim':
                d = _DKIM_D.search(rest)
                dkim.append((result, d.group(1).lower() if d else ''))
    if spf is None and received_spf:
        m = _RECEIVED_SPF.match(received_spf[0])
        if m:
            spf, present = m.group(1).lower(), True
    return AuthInfo(present, spf, tuple(dkim), dmarc)


class _HtmlScan(HTMLParser):
    '''Collects links (with their visible text), forms and visible text. Never fetches anything.'''

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.forms: list[FormInfo] = []
        self.chunks: list[str] = []
        self.password_inputs = 0
        self._anchor: dict | None = None
        self._form: dict | None = None
        self._skip = 0

    def _close_anchor(self) -> None:
        a, self._anchor = self._anchor, None
        if a and a['href'] and len(self.links) < _MAX_LINKS_COLLECTED:
            self.links.append(Link(a['href'].strip(), ' '.join(''.join(a['text']).split()), 'html'))

    def _close_form(self) -> None:
        f, self._form = self._form, None
        if f:
            self.forms.append(FormInfo(f['action'], f['pw'], tuple(f['types'])))

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = {k.lower(): (v or '') for k, v in attrs}
        if tag == 'a':
            self._close_anchor()
            self._anchor = {'href': a.get('href', ''), 'text': []}
        elif tag == 'form':
            self._close_form()
            self._form = {'action': a.get('action', ''), 'pw': False, 'types': []}
        elif tag == 'input':
            kind = (a.get('type') or 'text').lower()
            if kind == 'password':
                self.password_inputs += 1
                if self._form is not None:
                    self._form['pw'] = True
            if self._form is not None:
                self._form['types'].append(kind)
        elif tag in ('script', 'style'):
            self._skip += 1
        elif tag == 'br':
            self.chunks.append('\n')

    def handle_endtag(self, tag: str) -> None:
        if tag == 'a':
            self._close_anchor()
        elif tag == 'form':
            self._close_form()
        elif tag in ('script', 'style') and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.chunks.append(data)
        if self._anchor is not None:
            self._anchor['text'].append(data)

    def finish(self) -> None:
        self._close_anchor()
        self._close_form()


def _scan_html(html: str) -> _HtmlScan:
    scan = _HtmlScan()
    try:
        scan.feed(html)
        scan.close()
    except Exception:  # noqa: BLE001, S110  html.parser can choke on pathological input: keep what we have
        pass
    scan.finish()
    return scan


def _part_text(part) -> str:
    try:
        return str(part.get_content())
    except Exception:  # noqa: BLE001  unknown charset, corrupt encoding, ...
        payload = part.get_payload(decode=True) or b''
        return payload.decode('utf-8', 'replace')


def _filename(part) -> str:
    try:
        return str(part.get_filename() or '')
    except Exception:  # noqa: BLE001
        return ''


def _text_links(text: str) -> list[Link]:
    out = []
    for m in _TEXT_URL.finditer(text):
        out.append(Link(m.group(0).rstrip('.,;:!?'), '', 'text'))
        if len(out) >= _MAX_LINKS_COLLECTED:
            break
    return out


def parse_email(raw: str, limits: Mapping[str, int]) -> ParsedEmail:
    '''Parse ``raw``. Never raises.'''
    raw = (raw or '')[: int(limits['max_input_chars'])]
    body_cap = int(limits['max_body_chars'])
    try:
        msg = message_from_string(raw, policy=policy.default)
        keys = {k.lower() for k in msg}
    except Exception:  # noqa: BLE001
        msg, keys = None, set()
    has_headers = msg is not None and len(keys) >= 2 and bool(keys & _HEADER_MARKERS)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []
    meta: dict = {}

    if has_headers:
        def hdr(name: str) -> str:
            try:
                return str(msg.get(name, '') or '')
            except Exception:  # noqa: BLE001
                return ''

        def hdrs(name: str) -> list[str]:
            try:
                return [str(v) for v in (msg.get_all(name) or [])]
            except Exception:  # noqa: BLE001
                return []

        name, addr = parseaddr(hdr('From'))
        meta = {
            'subject': hdr('Subject'),
            'from_name': name,
            'from_addr': addr.lower(),
            'from_domain': domain_of(addr),
            'reply_to': tuple(a.lower() for _, a in getaddresses(hdrs('Reply-To')) if a),
            'return_path_domain': domain_of(parseaddr(hdr('Return-Path'))[1]),
            'received': tuple(re.sub(r'\s+', ' ', v).strip() for v in hdrs('Received')),
            'auth': parse_auth(hdrs('Authentication-Results'), hdrs('Received-SPF')),
        }
        try:
            for part in msg.walk():
                if part.is_multipart():
                    continue
                fname = _filename(part)
                if fname or part.get_content_disposition() == 'attachment':
                    if len(attachments) < int(limits['max_attachments']):
                        payload = part.get_payload(decode=True) or b''
                        attachments.append(Attachment(fname, part.get_content_type(), len(payload),
                                                      bytes(payload[:8])))
                    continue
                ctype = part.get_content_type()
                if ctype == 'text/plain':
                    text_parts.append(_part_text(part)[:body_cap])
                elif ctype == 'text/html':
                    html_parts.append(_part_text(part)[:body_cap])
        except Exception:  # noqa: BLE001, S110  broken MIME structure: keep what was read
            pass
    else:
        body = raw[:body_cap]
        (html_parts if _LOOKS_HTML.search(body) else text_parts).append(body)

    text_body = '\n'.join(text_parts)
    html_body = '\n'.join(html_parts)
    scan = _scan_html(html_body) if html_body else None
    html_text = ' '.join(''.join(scan.chunks).split()) if scan else ''
    links: list[Link] = list(scan.links) if scan else []
    links.extend(_text_links(text_body))
    if html_body:  # plain URLs written inside HTML text (not as anchors) still count
        links.extend(_text_links(html_text))
    seen: set[str] = set()
    unique = []
    for ln in links:
        if ln.href and (ln.href, ln.text) not in seen:
            seen.add((ln.href, ln.text))
            unique.append(ln)

    return ParsedEmail(
        raw_size=len(raw), has_headers=has_headers,
        subject=meta.get('subject', ''), from_name=meta.get('from_name', ''),
        from_addr=meta.get('from_addr', ''), from_domain=meta.get('from_domain', ''),
        reply_to=meta.get('reply_to', ()), return_path_domain=meta.get('return_path_domain', ''),
        received=meta.get('received', ()),
        auth=meta.get('auth', AuthInfo(False, None, (), None)),
        text_body=text_body, html_body=html_body,
        visible_text=(text_body + '\n' + html_text).strip(),
        links=tuple(unique), forms=tuple(scan.forms) if scan else (),
        password_inputs=scan.password_inputs if scan else 0,
        attachments=tuple(attachments),
    )
