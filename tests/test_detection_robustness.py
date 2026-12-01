'''Hostile input, speed and privacy. A security tool must never crash or stall on what it scans.'''
import json
import logging
import random
import string
import time

import pytest

from hookguard.detection import REGISTRY, DetectionEngine, EngineConfig
from hookguard.detection.config import load_defaults


@pytest.fixture(scope='module')
def engine():
    return DetectionEngine(EngineConfig(load_defaults()))


ALPHABET = string.printable + '\u0430\u202e\u200b\u3002%@:/\\[]<>"\'`\x00\x7f\u00e9\u0939'


def test_random_input_never_crashes_a_rule_or_leaves_the_score_range(engine):
    rng = random.Random(1234)
    for _ in range(1500):
        text = ''.join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 250)))
        for report in (engine.scan_url(text, offline=True), engine.scan_email(text, offline=True)):
            assert report.errors == [], (report.errors, text)
            assert 0.0 <= report.score <= 1.0 and report.decision in ('Safe', 'Suspicious', 'Phishing')


@pytest.mark.parametrize('url', [
    'http://' + 'a.' * 50_000 + 'com',
    'http://' + 'a' * 200_000 + '.com',
    'http://' + '@' * 100_000 + 'x.com',
    'http://' + '%41' * 50_000 + '.com',
    'http://[::ffff:127.0.0.1]/', 'http://[::1/', 'http://exa\x00mple.com',
    'http://paypal\u3002com\u3002evil\u3002com',
])
def test_pathological_urls_are_fast(engine, url):
    t0 = time.perf_counter()
    report = engine.scan_url(url, offline=True)
    assert time.perf_counter() - t0 < 2.0 and report.errors == []


@pytest.mark.parametrize('raw', [
    'Subject: x\nFrom: a@b.co\nReceived: x\n\n' + 'QUJD' * 500_000,
    'A' * 2_000_000,
    ' '.join(f'http://x{i}.example/' for i in range(20_000)),
    '<div>' * 100_000 + 'hi' + '</div>' * 100_000,
    '<a href="http://a.example">http://b.example</a>' * 20_000,
    'a.' * 500_000,
    'Dear ' * 200_000,
    'verify now ' * 200_000,
])
def test_pathological_emails_are_fast_and_bounded(engine, raw):
    t0 = time.perf_counter()
    report = engine.scan_email(raw, offline=True)
    assert time.perf_counter() - t0 < 3.0 and report.errors == []
    assert report.link_count <= engine.config.email['max_links']


def test_typical_scan_latency_is_a_few_milliseconds(engine):
    engine.scan_url('https://www.google.com', offline=True)           # warm caches
    t0 = time.perf_counter()
    for _ in range(200):
        engine.scan_url('https://paypal.com.secure-login.example.xyz/verify?x=1', offline=True)
    per_scan_ms = (time.perf_counter() - t0) * 1000 / 200
    assert per_scan_ms < 10, f'{per_scan_ms:.2f} ms per URL scan'


def test_every_rule_runs_when_enabled_and_none_when_disabled(engine):
    report = engine.scan_url('https://example.com', offline=True)
    assert {r for r in report.rules_run} == {r for r in REGISTRY if r.startswith('url.')}
    off = DetectionEngine(EngineConfig(load_defaults()).with_changes(
        {'rules': {rid: {'enabled': False} for rid in REGISTRY}}))
    assert off.scan_url('http://192.168.0.1/', offline=True).rules_run == []


def test_scanning_is_thread_safe_while_the_config_changes():
    import threading
    eng = DetectionEngine(EngineConfig(load_defaults()))
    failures = []

    def scan_loop():
        for _ in range(300):
            r = eng.scan_url('https://paypal.com.evil.com/', offline=True)
            if r.errors or r.decision not in ('Phishing', 'Suspicious'):
                failures.append(r.decision)

    def toggle_loop():
        for i in range(300):
            eng.set_rule_enabled('url.length', i % 2 == 0)

    threads = [threading.Thread(target=scan_loop) for _ in range(4)] + [
        threading.Thread(target=toggle_loop)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert failures == []


# ---- privacy ----------------------------------------------------------------------------------
def test_scanning_logs_nothing_and_writes_no_files(engine, caplog, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = set(tmp_path.iterdir())          # includes the conftest's own empty rules file
    with caplog.at_level(logging.DEBUG):
        engine.scan_url('https://secret-bank.example/?token=hunter2', offline=True)
        engine.scan_email('From: a@b.example\nReceived: x\n\nmy password is hunter2', offline=True)
    assert caplog.records == []
    assert set(tmp_path.iterdir()) == before


def test_report_holds_only_short_evidence_not_the_whole_input(engine):
    secret = 'S3CR3T-' * 400
    report = engine.scan_email('Dear Customer, ' + secret + ' verify now', offline=True)
    dumped = json.dumps(report.to_dict())
    assert secret not in dumped and len(dumped) < 20_000


def test_untrusted_text_in_findings_is_inert_for_a_renderer(engine):
    '''Evidence is plain text for the dashboard to HTML-escape; control and bidi characters are
    already neutralised so they cannot reorder or hide what is shown.'''
    report = engine.scan_url('https://a\u202eb.example/<script>alert(1)</script>', offline=True)
    blob = json.dumps(report.to_dict(), ensure_ascii=False)
    assert '\u202e' not in blob and '\x00' not in blob
