'''Optional network features: short-link expansion (HEAD), TLS probe, domain age, and the SSRF guard.

Nothing here touches the internet: lookups use a fake provider, or a throw-away HTTP server on
127.0.0.1 (with the SSRF guard deliberately relaxed for that one server).'''
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from hookguard.detection import DetectionEngine, EngineConfig
from hookguard.detection.config import load_defaults
from hookguard.detection.net import Expansion, LiveNetwork, TlsStatus, is_public_ip

NET_ON = {'network': {'enabled': True, 'expand_shorteners': True, 'tls_probe': True,
                      'domain_age': True}}
DELAY = 0.5


class FakeNet:
    '''A network provider that answers instantly-ish and records every call.'''

    def __init__(self, *, tls=None, age=None, dest='http://paypal.com.evil.example/login',
                 delay=0.0):
        self.calls, self._tls, self._age, self._dest, self._delay = [], tls, age, dest, delay

    def expand(self, url):
        self.calls.append(('expand', url))
        time.sleep(self._delay)
        return Expansion(self._dest, (url, self._dest))

    def tls_status(self, host, port):
        self.calls.append(('tls', host))
        time.sleep(self._delay)
        return TlsStatus(self._tls, True)

    def domain_age_days(self, domain):
        self.calls.append(('age', domain))
        return self._age


def engine_with(net, **changes):
    cfg = EngineConfig(load_defaults()).with_changes({**NET_ON, **changes})
    return DetectionEngine(cfg, network=net)


# ---- short links ------------------------------------------------------------------------------
def test_short_link_destination_is_revealed_and_scanned():
    net = FakeNet()
    r = engine_with(net).scan_url('https://bit.ly/abc')
    assert r.resolved_url == 'http://paypal.com.evil.example/login'
    assert r.decision == 'Phishing'
    assert any(f.title == 'Destination: Subdomain spoofing' for f in r.findings)
    assert ('expand', 'https://bit.ly/abc') in net.calls


def test_unresolvable_short_link_is_reported_not_trusted():
    class Dead(FakeNet):
        def expand(self, url):
            return Expansion(None, (url,), 'request failed')
    r = engine_with(Dead()).scan_url('https://bit.ly/abc')
    assert any(f.code == 'shortener.unresolved' for f in r.findings)


def test_nothing_goes_out_when_the_master_switch_is_off():
    net = FakeNet()
    eng = engine_with(net, network={'enabled': False})
    eng.scan_url('https://bit.ly/abc')
    eng.scan_email('From: a@b.example\nReceived: x\n\nhi', offline=False)
    assert net.calls == []


def test_offline_flag_overrides_the_config():
    net = FakeNet()
    engine_with(net).scan_url('https://bit.ly/abc', offline=True)
    assert net.calls == []


def test_each_feature_has_its_own_switch():
    net = FakeNet()
    engine_with(net, network={'expand_shorteners': False}).scan_url('https://bit.ly/abc')
    assert not [c for c in net.calls if c[0] == 'expand']


def test_a_shortener_is_expanded_only_once_even_inside_the_destination():
    net = FakeNet(dest='https://tinyurl.com/again')
    r = engine_with(net).scan_url('https://bit.ly/abc')
    assert len([c for c in net.calls if c[0] == 'expand']) == 1 and r.resolved_url


# ---- TLS --------------------------------------------------------------------------------------
@pytest.mark.parametrize('problem', ['expired', 'self_signed', 'hostname_mismatch', 'untrusted'])
def test_certificate_problems_are_flagged(problem):
    r = engine_with(FakeNet(tls=problem)).scan_url('https://shop.example.com/')
    assert f'https.cert_{problem}' in {f.code for f in r.findings}


def test_valid_certificate_adds_nothing_and_http_is_not_probed():
    net = FakeNet(tls=None)
    r = engine_with(net).scan_url('https://shop.example.com/')
    assert not {f.code for f in r.findings if f.code.startswith('https.')}
    net.calls.clear()
    engine_with(net).scan_url('http://shop.example.com/')
    assert not [c for c in net.calls if c[0] == 'tls']


# ---- domain age -------------------------------------------------------------------------------
MAIL = ('From: Boss <boss@fresh-company.example>\nReceived: from a by b; Tue, 1 Dec 2026 05:00:00 +0000\n'
        'Authentication-Results: x; spf=pass; dkim=pass header.d=fresh-company.example; dmarc=pass\n'
        'Subject: hi\n\nhello there')


@pytest.mark.parametrize('age,code', [(2, 'domain_age.very_new'), (20, 'domain_age.new')])
def test_new_sender_domains(age, code):
    r = engine_with(FakeNet(age=age)).scan_email(MAIL)
    assert code in {f.code for f in r.findings}


@pytest.mark.parametrize('age', [31, 4000, None])
def test_old_or_unknown_age_adds_nothing(age):
    r = engine_with(FakeNet(age=age)).scan_email(MAIL)
    assert not [f for f in r.findings if f.code.startswith('domain_age')]


def test_well_known_domains_are_never_looked_up():
    net = FakeNet(age=1)
    engine_with(net).scan_email(MAIL.replace('fresh-company.example', 'gmail.com'))
    engine_with(net).scan_email(MAIL.replace('fresh-company.example', 'paypal.com'))
    assert not [c for c in net.calls if c[0] == 'age']        # a lookup would leak the name


# ---- latency ----------------------------------------------------------------------------------
def test_slow_lookups_run_in_parallel_not_in_sequence():
    net = FakeNet(tls='expired', delay=DELAY)
    t0 = time.perf_counter()
    r = engine_with(net).scan_url('https://bit.ly/abc')       # TLS probe + HEAD expansion
    elapsed = time.perf_counter() - t0
    assert {c[0] for c in net.calls} == {'tls', 'expand'}
    assert 'https.cert_expired' in {f.code for f in r.findings}
    assert elapsed < DELAY * 1.8, f'lookups ran one after another ({elapsed:.2f}s)'


def test_a_hung_lookup_times_out_instead_of_hanging_the_scan():
    class Hung(FakeNet):
        def tls_status(self, host, port):
            time.sleep(1.2)
            return TlsStatus(None, True)
    eng = engine_with(Hung(), performance={'rule_timeout_seconds': 0.3})
    t0 = time.perf_counter()
    r = eng.scan_url('https://shop.example.com/')
    assert time.perf_counter() - t0 < 1.0
    assert any('timed out' in e for e in r.errors)


def test_a_crashing_rule_is_isolated():
    class Boom(FakeNet):
        def tls_status(self, host, port):
            raise RuntimeError('boom')
    r = engine_with(Boom()).scan_url('https://192.168.0.1/login')
    assert any('url.https_mismatch' in e for e in r.errors) and r.decision != 'Safe'                  # the other rules still decided


# ---- SSRF guard -------------------------------------------------------------------------------
@pytest.mark.parametrize('ip,expected', [
    ('8.8.8.8', True), ('2001:4860:4860::8888', True),
    ('127.0.0.1', False), ('10.0.0.1', False), ('172.16.0.1', False), ('192.168.1.1', False),
    ('169.254.169.254', False), ('100.64.0.1', False), ('0.0.0.0', False), ('224.0.0.1', False),
    ('::1', False), ('fe80::1', False), ('fd00::1', False),
    ('::ffff:127.0.0.1', False), ('64:ff9b::7f00:1', False), ('not-an-ip', False),
])
def test_only_globally_routable_addresses_are_allowed(ip, expected):
    assert is_public_ip(ip) is expected


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self, head_only):
        port = self.server.server_address[1]
        base = f'http://127.0.0.1:{port}'
        routes = {'/short': (301, base + '/mid'), '/mid': (302, base + '/final'),
                  '/final': (200, None), '/loop': (302, base + '/loop2'),
                  '/loop2': (302, base + '/loop'), '/nohead': (302, base + '/final')}
        if self.path == '/nohead' and head_only:
            self.send_response(405)
            self.end_headers()
            return
        status, loc = routes.get(self.path, (404, None))
        self.send_response(status)
        if loc:
            self.send_header('Location', loc)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_HEAD(self):
        self._respond(True)

    def do_GET(self):
        self._respond(False)


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{srv.server_address[1]}'
    srv.shutdown()


def live(allow_private):
    return LiveNetwork(lambda: EngineConfig(load_defaults()).network, allow_private=allow_private)


def test_live_head_follows_redirect_chain(server):
    res = live(True).expand(server + '/short')
    assert res.error is None and res.final_url == server + '/final'
    assert res.hops == (server + '/short', server + '/mid', server + '/final')


def test_live_falls_back_when_the_server_refuses_head(server):
    assert live(True).expand(server + '/nohead').final_url == server + '/final'


def test_live_redirect_loops_are_cut(server):
    res = live(True).expand(server + '/loop')
    assert res.final_url is None and 'loop' in res.error


def test_live_blocks_private_targets_by_default(server):
    for target in (server + '/short', server.replace('127.0.0.1', 'localhost') + '/short'):
        res = live(False).expand(target)
        assert res.final_url is None and 'blocked' in res.error


def test_every_redirect_hop_is_revalidated(server):
    net = live(False)
    real = net._request
    calls = []

    def first_hop_is_public(url, method, max_bytes, accept='*/*', extra=None):
        calls.append(url)
        if len(calls) == 1:                                   # a "public" host redirects inward
            return 302, 'http://169.254.169.254/latest/meta-data/', b''
        return real(url, method, max_bytes, accept, extra)
    net._request = first_hop_is_public
    res = net.expand('http://public.example/start')
    assert res.final_url is None and 'blocked' in res.error


def test_only_http_and_https_can_be_followed():
    res = live(True).expand('file:///etc/passwd')
    assert res.final_url is None and 'only http' in res.error
