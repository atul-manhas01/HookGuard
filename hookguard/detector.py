'''Combines the rule engine and the AI models into one verdict.

How the two are combined
  * The rule engine (hookguard.detection) always runs. It is fast, explainable and works offline.
  * The AI models are optional. When one is available its probability is blended with the rule
    score; when it is not (not installed, offline, out of memory) the rules decide alone.
  * HARD RULES WIN. A rule that carries a floor (for example "brand name in the subdomain of an
    unrelated domain" -> Phishing) sets the minimum verdict. The AI score is blended in first and
    the floor is applied afterwards, so a model can raise a verdict but can never talk a hard rule
    down.

The public names (Verdict, decide, check_url, check_email) are unchanged, so existing callers keep
working; ``Verdict.report`` is new and carries the full rule findings for the dashboard.
'''
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from .detection import ScanReport, get_engine, verdict_for
from .detection.base import VERDICT_RANK
from .models import email_phish_probability, url_phish_probability

USE_URL_MODEL = os.getenv('HOOKGUARD_USE_URL_MODEL', '0') == '1'
RULE_WEIGHT = float(os.getenv('HOOKGUARD_RULE_WEIGHT', '0.5'))  # rules' share of the URL score


@dataclass
class Verdict:
    decision: str
    score: float
    reasons: list[str] = field(default_factory=list)
    # Everything below is new and optional, so code that builds or reads the old three fields
    # is unaffected.
    report: dict[str, Any] | None = None       # ScanReport.to_dict(): findings, floor, timings
    model_probability: float | None = None     # None when no model was used
    rule_score: float | None = None            # score from the rules alone, before any model


def decide(score: float, floor: str | None = None) -> str:
    '''Map a 0..1 score (and an optional hard-rule floor) to Safe / Suspicious / Phishing, using
    the thresholds in the detection config.'''
    return verdict_for(score, floor, get_engine().config.thresholds)


def _with_floor(score: float, floor: str | None) -> float:
    '''Lift a score to the threshold of the hard-rule floor so the number shown never contradicts
    the verdict (a "Phishing" verdict is never displayed with a score below the phishing line).'''
    if floor not in VERDICT_RANK or floor == 'Safe':
        return score
    th = get_engine().config.thresholds
    return max(score, float(th['phishing' if floor == 'Phishing' else 'suspicious']))


def _reasons(report: ScanReport) -> list[str]:
    out: list[str] = []
    if report.listed == 'allowlist':
        out.append('On your allowlist, so it was not analysed.')
    for f in report.findings:
        out.append(f'{f.title}: {f.detail}')
    if report.resolved_url:
        out.append(f'Short link expands to: {report.resolved_url[:120]}')
    out.extend(f'note: {n}' for n in report.notes)
    out.extend(f'warning: a check did not finish ({e})' for e in report.errors)
    if not report.findings and report.listed != 'allowlist':
        out.append('no rule matched')
    return out


def check_url(text: str, use_model: bool | None = None) -> Verdict:
    use_model = USE_URL_MODEL if use_model is None else use_model
    report = get_engine().scan_url(text)
    reasons = _reasons(report)
    score = report.score
    p: float | None = None
    # A listed address is the owner's explicit decision: no model is consulted.
    if use_model and report.listed is None:
        try:
            p = url_phish_probability(text.strip())
            score = RULE_WEIGHT * report.score + (1 - RULE_WEIGHT) * p
            reasons.append(f'model: phishing probability {p:.2f}')
        except Exception as exc:  # noqa: BLE001  model missing or offline: rules only
            reasons.append(f'model unavailable, rules only ({type(exc).__name__})')
    score = _with_floor(score, report.floor)
    decision = report.decision if report.listed else decide(score, report.floor)
    return Verdict(decision, round(score, 3), reasons, report.to_dict(), p, round(report.score, 3))


def check_email(text: str) -> Verdict:
    report = get_engine().scan_email(text)
    reasons: list[str] = []
    p: float | None = None
    try:
        # Give the model the readable text, not raw MIME or HTML markup.
        p = email_phish_probability(report.body_text or text)
        reasons.append(f'model: phishing probability {p:.2f}')
    except Exception as exc:  # noqa: BLE001  model missing or out of memory: rules only
        reasons.append(f'email model unavailable ({type(exc).__name__}), using the rules only')
    if p is None and not report.examined:
        nothing = 'no links, headers or attachments were found, so there is nothing to check'
        return Verdict('Unknown', 0.0, [*reasons, nothing], report.to_dict(), None,
                       round(report.score, 3))
    reasons.extend(_reasons(report))
    # Rules and model are combined by taking the riskier of the two, then the hard-rule floor is
    # applied on top. (A weighted average would let a confident model dilute a hard rule.)
    score = _with_floor(max(p or 0.0, report.score), report.floor)
    return Verdict(decide(score, report.floor), round(score, 3), reasons, report.to_dict(), p,
                   round(report.score, 3))
