'''Test isolation: every test gets a fresh detection engine built from the shipped defaults, so a
user's own config/detection_rules.json (or HOOKGUARD_RULES_CONFIG) can never change the results.'''
import pytest

from hookguard.detection import reset_engine


@pytest.fixture(autouse=True)
def _default_engine(tmp_path, monkeypatch):
    empty = tmp_path / 'empty_rules.json'
    empty.write_text('{}', encoding='utf-8')  # "no overrides": defaults only
    monkeypatch.setenv('HOOKGUARD_RULES_CONFIG', str(empty))
    reset_engine()
    yield
    reset_engine()
