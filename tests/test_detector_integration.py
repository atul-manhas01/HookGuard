'''How the rule engine and the AI models combine in hookguard.detector. Models are mocked.'''
import json

import hookguard.detector as det
from hookguard.detection import get_engine


def no_model(_):
    raise AssertionError('the model must not be called here')


# ---- URL --------------------------------------------------------------------------------------
def test_a_model_can_never_talk_a_hard_rule_down(monkeypatch):
    monkeypatch.setattr(det, 'url_phish_probability', lambda _: 0.0)     # model says "totally safe"
    v = det.check_url('https://paypal.com.evil.com/', use_model=True)
    assert v.decision == 'Phishing'
    assert v.score >= get_engine().config.thresholds['phishing']        # score never contradicts it
    assert v.model_probability == 0.0


def test_model_and_rules_blend_when_no_hard_rule_fires(monkeypatch):
    monkeypatch.setattr(det, 'url_phish_probability', lambda _: 1.0)
    v = det.check_url('https://example.com', use_model=True)
    assert v.rule_score == 0.0 and v.score == 0.5 and v.decision == 'Suspicious'
    monkeypatch.setattr(det, 'url_phish_probability', lambda _: 0.0)
    assert det.check_url('https://www.google.com', use_model=True).decision == 'Safe'


def test_model_failure_falls_back_to_rules(monkeypatch):
    def boom(_):
        raise RuntimeError('offline')
    monkeypatch.setattr(det, 'url_phish_probability', boom)
    v = det.check_url('http://192.168.0.1/login', use_model=True)
    assert v.decision != 'Safe' and any('model unavailable' in r for r in v.reasons)


def test_model_is_not_consulted_for_listed_addresses(monkeypatch):
    monkeypatch.setattr(det, 'url_phish_probability', no_model)
    engine = get_engine()
    engine.set_config(engine.config.with_list_entries('allowlist', 'domains', ['trusted.example']))
    engine.set_config(engine.config.with_list_entries('denylist', 'domains', ['blocked.example']))
    ok = det.check_url('https://trusted.example/x', use_model=True)
    assert ok.decision == 'Safe' and ok.score == 0.0 and 'allowlist' in ok.reasons[0]
    assert det.check_url('https://blocked.example/', use_model=True).decision == 'Phishing'


def test_model_is_off_by_default(monkeypatch):
    monkeypatch.setattr(det, 'url_phish_probability', no_model)
    monkeypatch.setattr(det, 'USE_URL_MODEL', False)
    assert det.check_url('https://www.google.com').decision == 'Safe'


def test_verdict_keeps_its_original_shape_and_adds_a_report():
    old_style = det.Verdict('Safe', 0.1, ['x'])                      # positional, three fields
    assert (old_style.decision, old_style.score, old_style.reasons) == ('Safe', 0.1, ['x'])
    v = det.check_url('http://192.168.0.1/login', use_model=False)
    assert v.report['kind'] == 'url' and v.report['findings']
    json.dumps(v.report)                                              # dashboard-ready
    assert all(isinstance(r, str) for r in v.reasons)


def test_clean_url_says_no_rule_matched():
    assert det.check_url('https://www.google.com', use_model=False).reasons == ['no rule matched']


def test_decide_uses_the_configured_thresholds():
    assert det.decide(0.1) == 'Safe' and det.decide(0.5) == 'Suspicious'
    assert det.decide(0.9) == 'Phishing' and det.decide(0.1, 'Phishing') == 'Phishing'
    engine = get_engine()
    engine.set_config(engine.config.with_changes({'thresholds': {'suspicious': 0.2}}))
    assert det.decide(0.25) == 'Suspicious'


# ---- email ------------------------------------------------------------------------------------
def test_model_alone_can_flag_an_email(monkeypatch):
    monkeypatch.setattr(det, 'email_phish_probability', lambda _: 0.95)
    v = det.check_email('Hi, can you look at this when you have a minute?')
    assert v.decision == 'Phishing' and v.model_probability == 0.95


def test_a_hard_rule_beats_a_confident_model(monkeypatch):
    monkeypatch.setattr(det, 'email_phish_probability', lambda _: 0.01)
    v = det.check_email('See <a href="http://evil.example/">https://www.paypal.com/login</a>')
    assert v.decision == 'Phishing' and v.score >= 0.65


def test_model_failure_uses_rules_only_and_says_so(monkeypatch):
    def boom(_):
        raise MemoryError
    monkeypatch.setattr(det, 'email_phish_probability', boom)
    v = det.check_email('go to http://192.168.0.1/login')
    assert v.decision != 'Safe' and any('unavailable' in r for r in v.reasons)
    assert det.check_email('no links here').decision == 'Unknown'


def test_model_receives_readable_text_not_markup(monkeypatch):
    seen = []
    monkeypatch.setattr(det, 'email_phish_probability', lambda t: seen.append(t) or 0.0)
    det.check_email('<html><body><p>Hello <b>there</b></p><script>x()</script></body></html>')
    assert seen == ['Hello there']


def test_full_message_with_headers(monkeypatch):
    monkeypatch.setattr(det, 'email_phish_probability', lambda _: 0.0)
    raw = ('From: "CEO Jo" <jo@gmail.com>\nReply-To: a@evil-mail.example\nTo: me@example.com\n'
           'Subject: Wire Transfer\nReceived: from a by b; Tue, 1 Dec 2026 05:00:00 +0000\n'
           'Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\n\n'
           'Dear Customer, Immediate Action is required.')
    v = det.check_email(raw)
    assert v.decision == 'Phishing'
    assert v.report['floor'] == 'Phishing' and len(v.report['findings']) >= 5
