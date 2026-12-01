'''Config loading, validation and the admin operations the dashboard will call.'''
import json

import pytest

from hookguard.detection import REGISTRY, ConfigError, DetectionEngine, EngineConfig, load_config
from hookguard.detection.config import deep_merge, load_defaults, save_config, validate


def defaults():
    return load_defaults()


def test_shipped_defaults_are_valid_and_complete():
    assert validate(defaults()) == []
    assert set(defaults()['rules']) == set(REGISTRY)           # one config entry per rule


def test_shipped_user_config_is_valid(monkeypatch):
    from hookguard.detection.config import USER_CONFIG_PATH
    monkeypatch.delenv('HOOKGUARD_RULES_CONFIG', raising=False)
    assert USER_CONFIG_PATH.exists()
    cfg = load_config(USER_CONFIG_PATH)          # must load and validate; its values are the user's
    assert set(json.loads(USER_CONFIG_PATH.read_text(encoding='utf-8'))['rules']) <= set(REGISTRY)
    assert cfg.rule('url.homograph').points == 7  # unlisted settings still come from the defaults


@pytest.mark.parametrize('mutate,needle', [
    (lambda d: d['rules'].update({'url.nope': {}}), 'no such rule'),
    (lambda d: d['rules']['url.length'].update({'enabld': True}), 'unknown setting'),
    (lambda d: d['rules']['url.length'].update({'points': 'lots'}), 'must be a number'),
    (lambda d: d['rules']['url.length'].update({'enabled': 'yes'}), 'true or false'),
    (lambda d: d['rules']['url.length'].update({'floor': 'Banned'}), 'floor'),
    (lambda d: d['rules']['url.length']['params'].update({'max_length': '75'}), 'wrong type'),
    (lambda d: d['rules']['url.length']['params'].pop('max_length'), 'missing'),
    (lambda d: d['thresholds'].update({'suspicious': 0.9}), 'lower than phishing'),
    (lambda d: d.update({'sensitivity': 'extreme'}), 'must be one of'),
    (lambda d: d.update({'typo_key': 1}), 'unknown setting'),
    (lambda d: d['network'].update({'timeout_seconds': 500}), 'between'),
    (lambda d: d['allowlist'].update({'domains': 'example.com'}), 'list of domain names'),
    (lambda d: d['correlations'].append({'id': 'x'}), 'correlations'),
])
def test_bad_config_is_rejected_with_a_clear_message(mutate, needle):
    data = defaults()
    mutate(data)
    with pytest.raises(ConfigError) as exc:
        EngineConfig(data)
    assert needle in str(exc.value)


def test_user_file_may_override_only_what_it_changes(tmp_path):
    f = tmp_path / 'mine.json'
    f.write_text(json.dumps({'sensitivity': 'high', 'rules': {'url.length': {'enabled': False}}}))
    cfg = load_config(f)
    assert cfg.multiplier > 1.0 and cfg.rule('url.length').enabled is False
    assert cfg.rule('url.homograph').enabled is True            # untouched rules keep defaults
    assert cfg.rule('url.length').params['max_length'] == 75    # nested keys merge, not replace


def test_explicit_missing_file_is_an_error_and_broken_json_is_reported(tmp_path):
    with pytest.raises(ConfigError, match='not found'):
        load_config(tmp_path / 'absent.json')
    bad = tmp_path / 'bad.json'
    bad.write_text('{ not json')
    with pytest.raises(ConfigError, match='not valid JSON'):
        load_config(bad)


def test_snapshots_are_immutable_toggling_returns_a_new_config():
    cfg = EngineConfig(defaults())
    off = cfg.with_rule_enabled('email.urgency', False)
    assert cfg.rule('email.urgency').enabled and not off.rule('email.urgency').enabled
    with pytest.raises(ConfigError):
        cfg.with_rule_enabled('does.not.exist', False)


def test_invalid_change_never_replaces_the_working_config():
    engine = DetectionEngine(EngineConfig(defaults()))
    before = engine.config
    with pytest.raises(ConfigError):
        engine.set_config(before.with_changes({'thresholds': {'suspicious': 2}}))
    assert engine.config is before


def test_list_entries_are_normalised_and_deduplicated():
    cfg = EngineConfig(defaults()).with_list_entries(
        'allowlist', 'domains', [' Example.COM ', 'example.com.', '', 'b.example'])
    assert cfg.data['allowlist']['domains'] == ['b.example', 'example.com']
    with pytest.raises(ConfigError):
        cfg.with_list_entries('rules', 'domains', [])


def test_save_and_reload_round_trip(tmp_path):
    cfg = EngineConfig(defaults()).with_rule_enabled('url.length', False)
    path = save_config(cfg, tmp_path / 'sub' / 'rules.json')
    assert load_config(path).rule('url.length').enabled is False
    assert [p.name for p in path.parent.iterdir()] == ['rules.json']     # no temp files left


def test_rule_catalogue_for_the_dashboard():
    rules = DetectionEngine(EngineConfig(defaults())).list_rules()
    assert len(rules) == len(REGISTRY) == 23
    one = next(r for r in rules if r['id'] == 'url.subdomain_spoof')
    assert {'id', 'name', 'category', 'description', 'enabled', 'points', 'floor', 'uses_network',
            'params'} <= set(one)
    assert {r['category'] for r in rules} == {'url', 'email'}


@pytest.mark.parametrize('rule_id', ['url.ip_address', 'url.length', 'email.generic_greeting'])
def test_any_rule_can_become_a_hard_rule_from_json(rule_id):
    cfg = EngineConfig(defaults()).with_changes({'rules': {rule_id: {'floor': 'Phishing'}}})
    engine = DetectionEngine(cfg)
    probes = {'url.ip_address': lambda: engine.scan_url('http://10.1.2.3/', offline=True),
              'url.length': lambda: engine.scan_url('https://example.com/' + 'a' * 100,
                                                    offline=True),
              'email.generic_greeting': lambda: engine.scan_email('Dear Customer, hi',
                                                                  offline=True)}
    assert probes[rule_id]().decision == 'Phishing'


def test_deep_merge_replaces_lists_and_merges_dicts():
    assert deep_merge({'a': {'b': 1, 'c': 2}, 'l': [1, 2]}, {'a': {'b': 9}, 'l': [3]}) == \
        {'a': {'b': 9, 'c': 2}, 'l': [3]}
