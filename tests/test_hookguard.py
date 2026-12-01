import csv

import hookguard.detector as det
from hookguard.logging_utils import log_check
from hookguard.rules import analyze_url


def test_clean_https_scores_zero():
    assert analyze_url('https://www.google.com').score == 0


def test_missing_scheme_is_not_penalised():
    assert analyze_url('www.google.com').score == 0


def test_http_ip_login_is_high():
    assert analyze_url('http://192.168.0.1/login').score >= 5


def test_userinfo_trick_is_flagged():
    r = analyze_url('https://paypal.com@evil.example/')
    assert any('userinfo' in x for x in r.reasons)


def test_brand_lookalike_is_flagged():
    r = analyze_url('https://paypal.com.secure-login.example.xyz/verify')
    assert any('brand' in x for x in r.reasons) and r.normalized >= 0.5


def test_real_brand_domain_not_flagged():
    assert not any('brand' in x for x in analyze_url('https://www.paypal.com/signin').reasons)


def test_malformed_scheme_still_parsed():
    r = analyze_url('http:www.paypal.com')
    assert any('malformed' in x for x in r.reasons) and r.score >= 3


def test_empty_input_is_max_risk():
    assert analyze_url('').normalized == 1.0


def test_decide_thresholds():
    assert det.decide(0.1) == 'Safe'
    assert det.decide(0.5) == 'Suspicious'
    assert det.decide(0.9) == 'Phishing'


def test_url_model_failure_falls_back_to_rules(monkeypatch):
    def boom(_):
        raise RuntimeError('offline')

    monkeypatch.setattr(det, 'url_phish_probability', boom)
    v = det.check_url('http://192.168.0.1/login', use_model=True)
    assert v.decision != 'Safe' and any('model unavailable' in r for r in v.reasons)


def test_url_model_and_rules_combine(monkeypatch):
    monkeypatch.setattr(det, 'url_phish_probability', lambda _: 0.0)
    assert det.check_url('https://www.google.com', use_model=True).decision == 'Safe'


def test_email_uses_riskiest_link(monkeypatch):
    monkeypatch.setattr(det, 'email_phish_probability', lambda _: 0.1)
    v = det.check_email('Please verify at http://192.168.0.1/login now')
    assert v.decision != 'Safe'


def test_logging_is_off_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv('HOOKGUARD_LOG', raising=False)
    monkeypatch.setenv('HOOKGUARD_LOG_PATH', str(tmp_path / 'l.csv'))
    log_check('URL', 'http://x.com', 'Safe', 0.1)
    assert not (tmp_path / 'l.csv').exists()


def test_logging_hashes_and_guards_csv_injection(tmp_path, monkeypatch):
    p = tmp_path / 'l.csv'
    monkeypatch.setenv('HOOKGUARD_LOG', '1')
    monkeypatch.setenv('HOOKGUARD_LOG_PREVIEW', '1')
    monkeypatch.setenv('HOOKGUARD_LOG_PATH', str(p))
    log_check('Email/Message', '=HYPERLINK(http://evil)', 'Phishing', 0.9)
    rows = list(csv.reader(p.open()))
    assert rows[0][0] == 'timestamp_utc' and rows[1][3].startswith(chr(39) + '=')
    assert len(rows[1][2]) == 64


def test_email_without_model_checks_links_only(monkeypatch):
    def boom(_):
        raise MemoryError

    monkeypatch.setattr(det, 'email_phish_probability', boom)
    assert det.check_email('no links here').decision == 'Unknown'
    v = det.check_email('go to http://192.168.0.1/login')
    assert v.decision != 'Safe' and any('unavailable' in r for r in v.reasons)
