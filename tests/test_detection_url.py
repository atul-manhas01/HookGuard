'''URL rule tests. Every rule in the spec has a positive case and, where false positives are a
risk, a negative case. All scans run offline.'''
import pytest

from hookguard.detection import DetectionEngine, EngineConfig
from hookguard.detection.base import VERDICT_RANK
from hookguard.detection.config import load_defaults


@pytest.fixture
def engine():
    return DetectionEngine(EngineConfig(load_defaults()))


def scan(engine, url):
    return engine.scan_url(url, offline=True)


def codes(report):
    return {f.code for f in report.findings}


def at_least(report, verdict):
    return VERDICT_RANK[report.decision] >= VERDICT_RANK[verdict]


# ---- no false positives on ordinary addresses --------------------------------------------------
@pytest.mark.parametrize('url', [
    'https://www.google.com',
    'www.google.com',
    'https://www.paypal.com/signin',
    'HTTPS://WWW.PAYPAL.COM/SIGNIN',
    'https://paypal.com./login',                    # trailing dot is still paypal.com
    'https://accounts.google.com/signin/v2/identifier',
    'https://login.microsoftonline.com/common/oauth2',
    'https://github.com/anthropics/claude-code',
    'https://pineapple.com/menu',                   # "apple" inside another word is not Apple
    'https://en.wikipedia.org/wiki/Phishing',
    'https://m\u00fcnchen.de/',                     # real internationalised names are fine
    'https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444/',
    'https://\u0939\u093f\u0902\u0926\u0940.\u092d\u093e\u0930\u0924/',
    'https://caf\u00e9.fr',
])
def test_ordinary_addresses_are_safe(engine, url):
    r = scan(engine, url)
    assert r.decision == 'Safe', [f.title for f in r.findings]


# ---- A. URL rules from the spec ---------------------------------------------------------------
def test_homograph_cyrillic_a_in_brand(engine):
    r = scan(engine, 'https://p\u0430ypal.com/login')       # Cyrillic a (U+0430)
    assert 'homograph.mixed_script' in codes(r) and r.decision == 'Phishing'


def test_homograph_whole_label_lookalike_of_brand(engine):
    r = scan(engine, 'https://\u0430\u0440\u0440\u04cf\u0435.com')   # all-Cyrillic "apple"
    assert 'homograph.brand_lookalike' in codes(r) and r.decision == 'Phishing'


def test_homograph_seen_through_punycode(engine):
    r = scan(engine, 'https://xn--pypal-4ve.com/')            # punycode form of pаypal
    assert 'homograph.mixed_script' in codes(r) and r.decision == 'Phishing'


def test_homograph_zero_width_character(engine):
    r = scan(engine, 'https://pay\u200bpal.com')
    assert 'homograph.invisible' in codes(r)


@pytest.mark.parametrize('url', [
    'https://paypal.com.evil.com/',
    'https://www.paypal.com.evil.com/login',
    'https://secure.paypal.com.account-verify.net/x',
    'https://amazon.co.uk.evil-shop.com/',
])
def test_subdomain_spoofing(engine, url):
    r = scan(engine, url)
    assert 'subdomain.brand' in codes(r) and r.decision == 'Phishing'


def test_brand_subdomain_of_real_owner_is_fine(engine):
    assert scan(engine, 'https://paypal.com/x').decision == 'Safe'
    assert scan(engine, 'https://www.paypal.com.').decision == 'Safe'


def test_brand_on_free_hosting_is_flagged_but_softer(engine):
    r = scan(engine, 'https://paypal.github.io/')
    assert 'subdomain.brand_on_shared_host' in codes(r)
    assert r.decision == 'Suspicious'         # could be a legitimate project page


@pytest.mark.parametrize('tld', ['xyz', 'top', 'tk', 'club'])
def test_suspicious_tld_with_brand(engine, tld):
    r = scan(engine, f'https://amazon-deals.{tld}/')
    assert 'tld.with_brand' in codes(r) and at_least(r, 'Suspicious')


def test_suspicious_tld_alone_is_only_a_nudge(engine):
    r = scan(engine, 'https://random-site.top/')
    assert 'tld.risky' in codes(r) and r.decision == 'Safe'


def test_url_length_boundary_is_exactly_75(engine):
    base = 'https://example.com/'
    assert len(base + 'a' * 55) == 75
    assert 'length.over_limit' not in codes(scan(engine, base + 'a' * 55))
    r = scan(engine, base + 'a' * 56)
    assert 'length.over_limit' in codes(r)
    assert 'length.long' in codes(scan(engine, base + 'a' * 200))


def test_special_characters_in_domain(engine):
    assert 'special.hyphens' in codes(scan(engine, 'https://a-b-c.example.com'))
    assert 'special.hyphens' not in codes(scan(engine, 'https://a-b.example.com'))
    assert 'special.underscore' in codes(scan(engine, 'https://a_b.example.com'))


def test_at_sign_hides_real_host(engine):
    r = scan(engine, 'https://paypal.com@evil.example/')
    assert 'special.userinfo_domain' in codes(r) and r.decision == 'Phishing'
    assert 'special.userinfo' in codes(scan(engine, 'https://user@example.com/'))


def test_percent_encoded_at_sign_does_not_hide_the_real_host(engine):
    r = scan(engine, 'https://paypal.com%40evil.example/')
    assert at_least(r, 'Suspicious') and 'special.userinfo_domain' in codes(r)


@pytest.mark.parametrize('url,code', [
    ('http://192.168.0.1/login', 'ip.raw'),
    ('http://[2001:db8::1]/', 'ip.raw'),
    ('http://3232235777/', 'ip.obfuscated'),                 # decimal
    ('http://0xC0A80001/', 'ip.obfuscated'),                 # hex
    ('http://0300.0250.0.1/', 'ip.obfuscated'),              # octal
])
def test_ip_address_hosts(engine, url, code):
    r = scan(engine, url)
    assert code in codes(r) and at_least(r, 'Suspicious')


def test_https_word_inside_the_domain(engine):
    r = scan(engine, 'http://https-paypal-login.com/')
    assert 'https.fake_token' in codes(r) and r.decision == 'Phishing'


@pytest.mark.parametrize('url', [
    'https://google-login-verify.com/',
    'https://bankofamerica-secure-login.com/',
    'https://bank-of-america-verify.com/',
    'https://amazon-account-update.info/',
    'https://paypa1-account-verify.top/',                     # digit swap
    'https://gooogle-login.com/',                             # typo
])
def test_keyword_injection(engine, url):
    r = scan(engine, url)
    assert at_least(r, 'Suspicious'), (url, r.score)
    assert codes(r) & {'keyword.brand_words', 'brand.unrelated_domain'}


def test_brand_plus_keyword_in_path_of_unrelated_domain(engine):
    r = scan(engine, 'https://evil.example/paypal/login')
    assert 'keyword.brand_in_path' in codes(r)


def test_keywords_alone_are_a_small_signal(engine):
    assert scan(engine, 'https://example.com/login').decision == 'Safe'


def test_hyphen_chain_of_sensitive_words(engine):
    r = scan(engine, 'https://secure-login-update-account.com/')
    assert 'correlation.keyword_hyphen_chain' in codes(r) and r.decision == 'Suspicious'


def test_url_shortener_flagged_and_not_followed_offline(engine):
    r = scan(engine, 'https://bit.ly/3abcde')
    assert 'shortener.link' in codes(r)
    assert r.resolved_url is None


@pytest.mark.parametrize('url,code', [
    ('http://example.com', 'transport.insecure'),
    ('http:example.com', 'transport.malformed'),
    ('https://example.com:8080/', 'transport.odd_port'),
    ('https://example.com:99999999/', 'transport.bad_port'),
    ('javascript:alert(1)', 'transport.script_scheme'),
    ('data:text/html,<script>1</script>', 'transport.script_scheme'),
])
def test_transport_and_scheme(engine, url, code):
    assert code in codes(scan(engine, url))


def test_script_scheme_is_phishing(engine):
    assert scan(engine, 'javascript:alert(1)').decision == 'Phishing'


def test_deep_subdomains(engine):
    assert 'structure.deep' in codes(scan(engine, 'https://a.b.c.d.e.example.com'))


@pytest.mark.parametrize('url', ['%%%%', 'http://exa\x00mple.com', 'https://a<b.com'])
def test_invalid_characters_in_host(engine, url):
    r = scan(engine, url)
    assert 'structure.invalid_host' in codes(r) and at_least(r, 'Suspicious')


def test_empty_input_is_maximum_risk(engine):
    r = scan(engine, '')
    assert 'url.no_host' in codes(r) and r.decision == 'Phishing' and r.score == 1.0


# ---- lists, sensitivity, toggles --------------------------------------------------------------
def test_allowlist_covers_subdomains_only(engine):
    cfg = engine.config.with_list_entries('allowlist', 'domains', ['evil.com'])
    engine.set_config(cfg)
    r = scan(engine, 'https://paypal.com.evil.com/')
    assert r.decision == 'Safe' and r.listed == 'allowlist' and r.score == 0.0
    assert scan(engine, 'https://notevil.com.example/').listed is None
    assert scan(engine, 'https://evil.com.attacker.example/').listed is None


def test_denylist_forces_phishing(engine):
    engine.set_config(engine.config.with_list_entries('denylist', 'domains', ['example.org']))
    assert scan(engine, 'https://a.example.org/').decision == 'Phishing'
    assert scan(engine, 'https://notexample.org/').decision == 'Safe'


def test_sensitivity_scales_the_score_but_not_hard_rules(engine):
    url = 'https://amazon-deals.xyz/'
    base = scan(engine, url).rule_score
    high = DetectionEngine(engine.config.with_changes({'sensitivity': 'high'}))
    low = DetectionEngine(engine.config.with_changes({'sensitivity': 'low'}))
    assert scan(low, url).rule_score < base < scan(high, url).rule_score
    assert scan(low, 'https://paypal.com.evil.com/').decision == 'Phishing'   # hard rule


def test_rule_can_be_switched_off(engine):
    engine.set_rule_enabled('url.subdomain_spoof', False)
    r = scan(engine, 'https://paypal.com.evil.com/')
    assert 'subdomain.brand' not in codes(r) and 'url.subdomain_spoof' not in r.rules_run
    assert 'brand.unrelated_domain' in codes(r)         # the other brand rule still fires


def test_points_and_floor_come_from_config(engine):
    cfg = engine.config.with_changes({'rules': {'url.ip_address': {'floor': 'Phishing'}}})
    assert DetectionEngine(cfg).scan_url('http://192.168.0.1/', offline=True).decision == 'Phishing'


def test_input_with_spaces_checks_first_part_and_says_so(engine):
    r = scan(engine, 'https://example.com/ ignore me')
    assert any('spaces' in n for n in r.notes)


def test_overlong_input_is_truncated_not_crashed(engine):
    r = scan(engine, 'http://' + 'a' * 100_000 + '.com')
    assert r.errors == [] and any('longer than' in n for n in r.notes)
