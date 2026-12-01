'''Loading, validating, toggling and saving the detection-rules JSON config.

Layers (later wins):
  1. hookguard/detection/default_rules.json   shipped defaults, always complete
  2. config/detection_rules.json  or  $HOOKGUARD_RULES_CONFIG   optional user overrides; may hold
     only the keys the user wants to change (nested objects are merged key by key, lists replace).

Anything wrong in the file (typo'd key, text where a number belongs, unknown rule id, thresholds
out of order) is reported with a clear message instead of silently doing the wrong thing.
Configs are immutable snapshots: changing a setting returns a NEW EngineConfig, so a scan that is
running while the dashboard flips a switch always sees one consistent set of rules.
'''
from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .base import FLOORS, REGISTRY, RuleSettings

DEFAULTS_PATH = Path(__file__).with_name('default_rules.json')
ENV_VAR = 'HOOKGUARD_RULES_CONFIG'
PROJECT_ROOT = Path(__file__).resolve().parents[2]
USER_CONFIG_PATH = PROJECT_ROOT / 'config' / 'detection_rules.json'

_TOP_KEYS = {
    'version', 'sensitivity', 'sensitivity_multipliers', 'thresholds', 'network', 'performance',
    'limits', 'email', 'brand_matching', 'allowlist', 'denylist', 'lists', 'brands', 'rules',
    'correlations',
}
_RULE_KEYS = {'enabled', 'points', 'floor', 'params', 'description'}


class ConfigError(ValueError):
    '''Raised with a human-readable list of everything that is wrong with the config.'''


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _type_ok(value: Any, expected: Any) -> bool:
    if expected is bool:
        return isinstance(value, bool)
    if expected is float:
        return _is_number(value)
    if expected is int:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, expected)


def deep_merge(base: dict, override: dict) -> dict:
    '''Return ``base`` updated with ``override``; dicts merge recursively, everything else replaces.'''
    out = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def _load_json(path: Path) -> dict:
    try:
        with path.open(encoding='utf-8') as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise ConfigError(f'{path}: not valid JSON (line {exc.lineno}, column {exc.colno}: '
                          f'{exc.msg})') from exc
    except OSError as exc:
        raise ConfigError(f'{path}: cannot be read ({exc.strerror})') from exc
    if not isinstance(data, dict):
        raise ConfigError(f'{path}: the top level must be a JSON object')
    return data


def _ensure_rules_imported() -> None:
    from . import email_rules, url_rules  # noqa: F401  (importing registers the rules)


def validate(data: dict) -> list[str]:
    '''Return a list of problems (empty list = valid).'''
    _ensure_rules_imported()
    errs: list[str] = []

    def num(path: str, v: Any, lo: float | None = None, hi: float | None = None) -> None:
        if not _is_number(v):
            errs.append(f'{path}: must be a number')
        elif (lo is not None and v < lo) or (hi is not None and v > hi):
            errs.append(f'{path}: must be between {lo} and {hi}')

    def boolean(path: str, v: Any) -> None:
        if not isinstance(v, bool):
            errs.append(f'{path}: must be true or false')

    unknown = {k for k in data if k not in _TOP_KEYS and not k.startswith('_')}
    for k in sorted(unknown):
        errs.append(f'{k}: unknown setting (typo?)')
    for k in sorted(_TOP_KEYS - set(data)):
        errs.append(f'{k}: missing')
    for k in ('thresholds', 'sensitivity_multipliers', 'network', 'performance', 'limits',
              'email', 'brand_matching', 'allowlist', 'denylist', 'lists', 'rules'):
        if k in data and not isinstance(data[k], dict):
            errs.append(f'{k}: must be a JSON object')
    if not isinstance(data.get('sensitivity'), str):
        errs.append('sensitivity: must be text such as "balanced"')
    if errs:  # structure is wrong, so the detailed checks below would only add noise
        return errs

    th = data['thresholds']
    for k in ('suspicious', 'phishing'):
        num(f'thresholds.{k}', th.get(k), 0, 1)
    num('thresholds.max_points', th.get('max_points'), 1, 1000)
    if _is_number(th.get('suspicious')) and _is_number(th.get('phishing')) \
            and th['suspicious'] >= th['phishing']:
        errs.append('thresholds: suspicious must be lower than phishing')

    mult = data['sensitivity_multipliers']
    if not isinstance(mult, dict) or not mult:
        errs.append('sensitivity_multipliers: must be an object like {"balanced": 1.0}')
    else:
        for k, v in mult.items():
            num(f'sensitivity_multipliers.{k}', v, 0.1, 5)
        if data['sensitivity'] not in mult:
            errs.append(f'sensitivity: must be one of {sorted(mult)}')

    net = data['network']
    for k in ('enabled', 'expand_shorteners', 'tls_probe', 'domain_age'):
        boolean(f'network.{k}', net.get(k))
    num('network.timeout_seconds', net.get('timeout_seconds'), 0.2, 30)
    num('network.max_redirects', net.get('max_redirects'), 0, 10)
    num('network.max_response_bytes', net.get('max_response_bytes'), 1024, 10_000_000)
    if not isinstance(net.get('user_agent'), str) or not net['user_agent']:
        errs.append('network.user_agent: must be non-empty text')

    perf = data['performance']
    boolean('performance.parallel', perf.get('parallel'))
    num('performance.max_workers', perf.get('max_workers'), 1, 64)
    num('performance.rule_timeout_seconds', perf.get('rule_timeout_seconds'), 0.2, 120)

    for k in ('max_input_chars', 'max_url_chars', 'max_body_chars', 'max_attachments'):
        num(f'limits.{k}', data['limits'].get(k), 1, 100_000_000)

    em = data['email']
    boolean('email.scan_links', em.get('scan_links'))
    boolean('email.network_on_links', em.get('network_on_links'))
    num('email.max_links', em.get('max_links'), 0, 500)
    num('email.link_weight', em.get('link_weight'), 0, 2)

    bm = data['brand_matching']
    num('brand_matching.substring_min_len', bm.get('substring_min_len'), 3, 20)
    boolean('brand_matching.typosquat', bm.get('typosquat'))
    boolean('brand_matching.leet', bm.get('leet'))

    for section, keys in (('allowlist', ('domains',)), ('denylist', ('domains', 'sender_domains'))):
        for k in keys:
            v = data[section].get(k)
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                errs.append(f'{section}.{k}: must be a list of domain names')

    for name, items in data['lists'].items():
        if name.startswith('_'):
            continue
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            errs.append(f'lists.{name}: must be a list of text values')

    if not isinstance(data['brands'], list):
        errs.append('brands: must be a list')
    else:
        for i, b in enumerate(data['brands']):
            ok = (isinstance(b, dict) and isinstance(b.get('name'), str)
                  and isinstance(b.get('keywords'), list) and b['keywords']
                  and isinstance(b.get('domains'), list)
                  and all(isinstance(x, str) for x in b['keywords'] + b['domains']))
            if not ok:
                errs.append(f'brands[{i}]: needs "name", "keywords" (list) and "domains" (list)')

    rules = data['rules']
    for rid in sorted(set(rules) - set(REGISTRY)):
        errs.append(f'rules.{rid}: no such rule')
    for rid, rule in REGISTRY.items():
        r = rules.get(rid)
        if not isinstance(r, dict):
            errs.append(f'rules.{rid}: missing')
            continue
        for k in sorted(set(r) - _RULE_KEYS):
            errs.append(f'rules.{rid}.{k}: unknown setting (typo?)')
        boolean(f'rules.{rid}.enabled', r.get('enabled'))
        num(f'rules.{rid}.points', r.get('points'), 0, 100)
        if r.get('floor') not in FLOORS:
            errs.append(f'rules.{rid}.floor: must be null, "Suspicious" or "Phishing"')
        params = r.get('params')
        if not isinstance(params, dict):
            errs.append(f'rules.{rid}.params: must be an object')
            continue
        for k in sorted(set(params) - set(rule.params_schema)):
            errs.append(f'rules.{rid}.params.{k}: unknown setting (typo?)')
        for k, expected in rule.params_schema.items():
            if k not in params:
                errs.append(f'rules.{rid}.params.{k}: missing')
            elif not _type_ok(params[k], expected):
                errs.append(f'rules.{rid}.params.{k}: wrong type, expected '
                            f'{getattr(expected, "__name__", expected)}')
            elif k.endswith('_floor') and params[k] not in FLOORS:
                errs.append(f'rules.{rid}.params.{k}: must be null, "Suspicious" or "Phishing"')

    if not isinstance(data['correlations'], list):
        errs.append('correlations: must be a list')
    else:
        for i, c in enumerate(data['correlations']):
            ok = (isinstance(c, dict) and isinstance(c.get('id'), str)
                  and isinstance(c.get('codes'), list) and len(c['codes']) >= 2
                  and _is_number(c.get('points')) and c.get('floor') in FLOORS
                  and isinstance(c.get('title'), str) and isinstance(c.get('detail'), str))
            if not ok:
                errs.append(f'correlations[{i}]: needs id, codes (2+), points, floor, title, detail')
    return errs


class EngineConfig:
    '''A validated, read-only snapshot of the configuration.'''

    def __init__(self, data: dict) -> None:
        errs = validate(data)
        if errs:
            raise ConfigError('invalid detection config:\n  - ' + '\n  - '.join(errs))
        self.data = copy.deepcopy(data)
        self.thresholds = self.data['thresholds']
        self.network = self.data['network']
        self.performance = self.data['performance']
        self.limits = self.data['limits']
        self.email = self.data['email']
        self.brand_matching = self.data['brand_matching']
        self.multiplier = float(self.data['sensitivity_multipliers'][self.data['sensitivity']])
        self._lists = {k: tuple(v) for k, v in self.data['lists'].items() if not k.startswith('_')}
        self._sets = {k: frozenset(x.lower() for x in v) for k, v in self._lists.items()}
        self.allow_domains = frozenset(d.lower().strip('. ') for d in self.data['allowlist']['domains'])
        self.deny_domains = frozenset(d.lower().strip('. ') for d in self.data['denylist']['domains'])
        self.deny_senders = frozenset(
            d.lower().strip('. ') for d in self.data['denylist']['sender_domains'])
        self.correlations = tuple(self.data['correlations'])
        self._rules = {
            rid: RuleSettings(bool(r['enabled']), float(r['points']), r['floor'], dict(r['params']))
            for rid, r in self.data['rules'].items()
        }

    # --- read access -------------------------------------------------------------------------
    def rule(self, rule_id: str) -> RuleSettings:
        return self._rules[rule_id]

    def list(self, name: str) -> tuple[str, ...]:
        return self._lists[name]

    def set_of(self, name: str) -> frozenset:
        '''Lower-cased frozenset of a named list, for fast membership tests.'''
        return self._sets[name]

    # --- "modify" returns a new snapshot -----------------------------------------------------
    def with_changes(self, changes: dict) -> EngineConfig:
        '''New config with ``changes`` deep-merged in (validated before it is returned).'''
        return EngineConfig(deep_merge(self.data, changes))

    def with_rule_enabled(self, rule_id: str, enabled: bool) -> EngineConfig:
        if rule_id not in REGISTRY:
            raise ConfigError(f'rules.{rule_id}: no such rule')
        return self.with_changes({'rules': {rule_id: {'enabled': bool(enabled)}}})

    def with_list_entries(self, section: str, key: str, domains: list[str]) -> EngineConfig:
        '''Replace allowlist.domains / denylist.domains / denylist.sender_domains.'''
        if section not in ('allowlist', 'denylist'):
            raise ConfigError(f'{section}: not a list section')
        clean = sorted({d.strip().lower().strip('.') for d in domains if d and d.strip()})
        return self.with_changes({section: {key: clean}})


def load_defaults() -> dict:
    _ensure_rules_imported()
    return _load_json(DEFAULTS_PATH)


def resolve_user_path(path: str | os.PathLike | None = None) -> tuple[Path | None, bool]:
    '''Return (path, explicit). ``explicit`` is True when the caller or the environment named it,
    in which case a missing file is an error rather than being silently skipped.'''
    if path:
        return Path(path), True
    env = os.getenv(ENV_VAR)
    if env:
        return Path(env), True
    return (USER_CONFIG_PATH if USER_CONFIG_PATH.exists() else None), False


def load_config(path: str | os.PathLike | None = None) -> EngineConfig:
    '''Load defaults, apply the user's overrides when present, validate, return a snapshot.'''
    data = load_defaults()
    user_path, explicit = resolve_user_path(path)
    if user_path is not None:
        if user_path.exists():
            data = deep_merge(data, _load_json(user_path))
        elif explicit:
            raise ConfigError(f'{user_path}: config file not found')
    return EngineConfig(data)


def save_config(cfg: EngineConfig, path: str | os.PathLike | None = None) -> Path:
    '''Atomically write the full effective config (used by the dashboard's admin controls).'''
    target = Path(path) if path else (Path(os.getenv(ENV_VAR)) if os.getenv(ENV_VAR)
                                      else USER_CONFIG_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix='.rules-', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(cfg.data, f, indent=2, ensure_ascii=False)
            f.write('\n')
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target
