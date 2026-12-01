'''HookGuard detection engine: modular, configurable URL and email phishing rules.

    from hookguard.detection import get_engine
    report = get_engine().scan_url('http://paypal.com.evil.example/login')
    report.decision, report.score, [f.title for f in report.findings]
'''
from __future__ import annotations

import threading

from . import email_rules, url_rules  # noqa: F401  (importing registers every rule)
from .base import REGISTRY, Finding
from .config import ConfigError, EngineConfig, load_config, save_config
from .engine import DetectionEngine, ScanReport, verdict_for

__all__ = [
    'REGISTRY',
    'ConfigError',
    'DetectionEngine',
    'EngineConfig',
    'Finding',
    'ScanReport',
    'get_engine',
    'load_config',
    'reset_engine',
    'save_config',
    'verdict_for',
]

_engine: DetectionEngine | None = None
_lock = threading.Lock()


def get_engine() -> DetectionEngine:
    '''The process-wide engine (created on first use from the JSON config).'''
    global _engine
    with _lock:
        if _engine is None:
            _engine = DetectionEngine()
        return _engine


def reset_engine() -> None:
    '''Drop the shared engine (tests, or after editing the config file by hand).'''
    global _engine
    with _lock:
        if _engine is not None:
            _engine.close()
        _engine = None
