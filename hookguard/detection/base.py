'''Shared types for the detection engine: findings, rule base class and registry.

Design rules every rule follows:
  * A rule is a small class with a stable ``id`` that can be switched on or off in the JSON
    config (and therefore from the dashboard).
  * A rule never raises on bad input; the engine also isolates rule crashes, so one broken rule
    can never take the scan down.
  * A rule returns ``Finding`` objects. Points come from the config, not from the code.
  * Nothing is logged and nothing is stored. Rules only look at the data in the ScanContext.
'''
from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

if TYPE_CHECKING:  # imported for type checking only, avoids import cycles
    from .brands import BrandMatcher
    from .config import EngineConfig
    from .email_parse import ParsedEmail
    from .net import NetworkProvider
    from .urlinfo import UrlInfo

VERDICT_RANK = {'Safe': 0, 'Suspicious': 1, 'Phishing': 2}
FLOORS = (None, 'Suspicious', 'Phishing')


def safe_text(value: str, limit: int = 80) -> str:
    '''Make attacker-controlled text safe to show: control, bidi and zero-width characters are
    replaced with a visible <U+XXXX> marker, and the length is capped. HTML escaping is still the
    job of whatever renders the text (the dashboard must escape it too).'''
    out = []
    for ch in value:
        if unicodedata.category(ch) in ('Cc', 'Cf', 'Cs', 'Co', 'Cn', 'Zl', 'Zp'):
            out.append(f'<U+{ord(ch):04X}>')
        else:
            out.append(ch)
        if len(out) >= limit:
            out.append('...')
            break
    return ''.join(out)


@dataclass(frozen=True)
class Finding:
    '''One reason a scan was flagged. This is exactly what the "why was this flagged" panel shows.'''
    rule_id: str          # e.g. 'url.homograph'
    code: str             # specific signal, e.g. 'homograph.mixed_script' (used by correlations)
    title: str            # short label, e.g. 'Suspicious TLD'
    detail: str           # plain-English explanation
    points: float         # raw points before the sensitivity multiplier
    category: str         # 'url' or 'email'
    group: str | None = None   # findings in one group do not stack, the highest one counts
    floor: str | None = None   # hard rule: forces at least this verdict ('Suspicious'/'Phishing')
    evidence: str = ''    # short sanitized snippet of the offending input

    def to_dict(self) -> dict[str, Any]:
        return {
            'rule_id': self.rule_id, 'code': self.code, 'title': self.title,
            'detail': self.detail, 'points': round(self.points, 2), 'category': self.category,
            'group': self.group, 'floor': self.floor, 'evidence': self.evidence,
        }


@dataclass(frozen=True)
class RuleSettings:
    '''The per-rule section of the JSON config.'''
    enabled: bool
    points: float
    floor: str | None
    params: Mapping[str, Any]


@dataclass
class ScanContext:
    '''Everything a rule may look at. Rules treat it as read-only.'''
    kind: str                              # 'url' or 'email'
    cfg: EngineConfig
    brands: BrandMatcher
    net: NetworkProvider
    network_allowed: bool                  # master switch for any outbound request
    url: UrlInfo | None = None
    email: ParsedEmail | None = None

    def may_use_network(self, feature: str) -> bool:
        '''True when outbound lookups are enabled globally AND for this feature.'''
        return bool(self.network_allowed and self.cfg.network.get(feature, False))


class Rule:
    '''Base class. Subclasses set the class attributes and implement ``run``.'''
    id: ClassVar[str] = ''
    name: ClassVar[str] = ''
    category: ClassVar[str] = ''           # 'url' or 'email'
    description: ClassVar[str] = ''
    uses_network: ClassVar[bool] = False   # True: dispatched to the thread pool, runs in parallel
    # True when the rule marks only SOME of its findings as "strong" (strong=True); the configured
    # floor then applies to those alone. False: the floor applies to every finding of the rule, so
    # a non-coder can turn any rule into a hard rule just by setting "floor" in the JSON.
    has_strong_signals: ClassVar[bool] = False
    # parameter name -> accepted python type(s); the config loader validates against this
    params_schema: ClassVar[Mapping[str, Any]] = {}

    def run(self, ctx: ScanContext, s: RuleSettings) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError

    def finding(self, s: RuleSettings, code: str, title: str, detail: str,
                points: float | None = None, *, group: str | None = None,
                strong: bool = False, floor: str | None = None,
                evidence: str = '') -> Finding:
        '''Build a Finding. ``strong=True`` marks the rule's strongest signal, which carries the
        rule's configured hard-rule floor (if any); for rules without strong signals
        (``has_strong_signals`` False) every finding carries it. ``floor`` sets a specific floor
        instead.'''
        return Finding(
            rule_id=self.id, code=code, title=title, detail=detail,
            points=float(s.points if points is None else points), category=self.category,
            group=group, floor=floor if floor is not None else (
                s.floor if (strong or not self.has_strong_signals) else None),
            evidence=safe_text(evidence) if evidence else '',
        )


REGISTRY: dict[str, Rule] = {}


def register(cls: type[Rule]) -> type[Rule]:
    '''Class decorator: add the rule to the global registry.'''
    if not cls.id or cls.id in REGISTRY:
        raise RuntimeError(f'bad or duplicate rule id: {cls.id!r}')
    REGISTRY[cls.id] = cls()
    return cls
