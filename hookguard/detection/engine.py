'''The detection engine: runs the enabled rules, aggregates findings, applies hard-rule floors.

How a score is produced
  1. Every enabled rule returns findings (each with points, maybe a group and a floor).
  2. Findings in the same *group* do not stack: only the highest counts. That stops one brand
     trick (say paypal.com.evil.com) from being counted three times by three overlapping rules.
  3. Points are summed, multiplied by the sensitivity setting, and divided by thresholds.max_points
     (capped at 1.0) to give the rule score.
  4. Hard rules: any finding with a floor forces at least that verdict no matter how low the
     score is. Correlation rules add a floor when specific signals appear together.
  5. detector.py then blends this with the AI model score; the floor still applies afterwards,
     so a hard rule can never be talked down by a model.

Latency. The local rules take microseconds each and are CPU-bound, so running them in threads
would only add overhead (Python's GIL). What is worth parallelising is anything that waits on the
network. Those rules (and short-link expansion) are submitted to a thread pool FIRST, the instant
local rules run on the calling thread meanwhile, and the results are collected at the end, so the
total wait is that of the slowest lookup, not the sum.
'''
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from typing import Any

from .base import REGISTRY, VERDICT_RANK, Finding, ScanContext, safe_text
from .brands import BrandMatcher, build_matcher
from .config import EngineConfig, load_config, save_config
from .email_parse import parse_email
from .net import LiveNetwork, NetworkProvider
from .urlinfo import parse_url

_LINK_SKIP = ('mailto:', 'tel:', '#', 'cid:', 'sms:')


def verdict_for(score: float, floor: str | None, thresholds: dict) -> str:
    '''Map a 0..1 score (and an optional hard-rule floor) to Safe / Suspicious / Phishing.'''
    if score >= thresholds['phishing']:
        verdict = 'Phishing'
    elif score >= thresholds['suspicious']:
        verdict = 'Suspicious'
    else:
        verdict = 'Safe'
    if floor and VERDICT_RANK[floor] > VERDICT_RANK[verdict]:
        verdict = floor
    return verdict


def _max_floor(findings: list[Finding]) -> str | None:
    best = None
    for f in findings:
        if f.floor and (best is None or VERDICT_RANK[f.floor] > VERDICT_RANK[best]):
            best = f.floor
    return best


@dataclass
class ScanReport:
    '''Everything the engine learned about one URL or email. Contains no raw user input beyond
    short sanitized evidence snippets, and is never logged by this package.'''
    kind: str
    findings: list[Finding] = field(default_factory=list)
    total_points: float = 0.0
    rule_score: float = 0.0           # 0..1 from points alone
    score: float = 0.0                # rule_score lifted to the floor's threshold if needed
    floor: str | None = None
    decision: str = 'Safe'            # verdict from the rules alone
    listed: str | None = None         # 'allowlist' | 'denylist'
    resolved_url: str | None = None   # final destination of a short link
    redirect_chain: tuple[str, ...] = ()
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    rules_run: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    body_text: str = ''               # text to hand to the AI model (emails)
    examined: bool = True             # False when there was nothing to analyse
    link_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        '''JSON-safe form for the dashboard. All strings are plain text: escape before HTML.'''
        return {
            'kind': self.kind, 'decision': self.decision, 'score': round(self.score, 3),
            'rule_score': round(self.rule_score, 3), 'floor': self.floor, 'listed': self.listed,
            'findings': [f.to_dict() for f in self.findings],
            'resolved_url': self.resolved_url, 'redirect_chain': list(self.redirect_chain),
            'errors': list(self.errors), 'notes': list(self.notes),
            'rules_run': list(self.rules_run), 'elapsed_ms': round(self.elapsed_ms, 2),
            'link_count': self.link_count,
        }


@dataclass
class _Partial:
    '''Intermediate result of scanning one URL (used for the URL itself, short-link destinations
    and every link in an email).'''
    findings: list[Finding] = field(default_factory=list)
    listed: str | None = None
    resolved_url: str | None = None
    chain: tuple[str, ...] = ()
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)


def _domain_listed(host: str, domains: frozenset) -> bool:
    return bool(host) and any(host == d or host.endswith('.' + d) for d in domains)


class DetectionEngine:
    def __init__(self, config: EngineConfig | None = None,
                 network: NetworkProvider | None = None) -> None:
        cfg = config or load_config()
        self._lock = threading.Lock()
        self._live = LiveNetwork(lambda: self._rt[0].network)
        self._net: NetworkProvider = network or self._live
        self._pool: ThreadPoolExecutor | None = None
        self._pool_size = 0
        self._rt: tuple[EngineConfig, BrandMatcher] = (cfg, self._matcher_for(cfg))

    # ---- configuration -----------------------------------------------------------------------
    @staticmethod
    def _matcher_for(cfg: EngineConfig) -> BrandMatcher:
        bm = cfg.brand_matching
        return build_matcher(cfg.data['brands'], bm['substring_min_len'], bm['typosquat'],
                             bm['leet'])

    @property
    def config(self) -> EngineConfig:
        return self._rt[0]

    def set_config(self, cfg: EngineConfig) -> None:
        '''Atomically swap in a new configuration. Scans already running keep the old one.'''
        self._rt = (cfg, self._matcher_for(cfg))

    def reload(self, path: str | None = None) -> None:
        self.set_config(load_config(path))

    def set_rule_enabled(self, rule_id: str, enabled: bool, persist: bool = False) -> None:
        cfg = self.config.with_rule_enabled(rule_id, enabled)
        self.set_config(cfg)
        if persist:
            save_config(cfg)

    def list_rules(self) -> list[dict[str, Any]]:
        '''Rule catalogue for the dashboard (toggle switches, sensitivity sliders).'''
        cfg = self.config
        out = []
        for rid, rule in REGISTRY.items():
            s = cfg.rule(rid)
            out.append({
                'id': rid, 'name': rule.name, 'category': rule.category,
                'description': cfg.data['rules'][rid].get('description') or rule.description,
                'enabled': s.enabled, 'points': s.points, 'floor': s.floor,
                'uses_network': rule.uses_network, 'params': dict(s.params),
            })
        return out

    def close(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)
            self._pool = None

    # ---- internals ---------------------------------------------------------------------------
    def _get_pool(self, cfg: EngineConfig) -> ThreadPoolExecutor:
        size = int(cfg.performance['max_workers'])
        with self._lock:
            if self._pool is None or size != self._pool_size:
                if self._pool is not None:
                    self._pool.shutdown(wait=False)
                self._pool = ThreadPoolExecutor(max_workers=size, thread_name_prefix='hg-rule')
                self._pool_size = size
            return self._pool

    @staticmethod
    def _safe_run(rule, ctx: ScanContext, cfg: EngineConfig) -> tuple[list[Finding], str | None]:
        '''Run one rule; a crashing rule is reported by id and never stops the scan.'''
        try:
            return rule.run(ctx, cfg.rule(rule.id)), None
        except Exception as exc:  # noqa: BLE001
            return [], f'{rule.id}: {type(exc).__name__}'

    def _run_rules(self, ctx: ScanContext, category: str, cfg: EngineConfig,
                   extra_jobs: list | None = None):
        '''Run enabled rules of a category. Returns (findings, errors, rule_ids_run, extra_results).

        ``extra_jobs`` are (callable, args) pairs, such as short-link expansion, that should
        overlap with the rule run; their return values are given back in order.'''
        rules = [r for r in REGISTRY.values() if r.category == category and cfg.rule(r.id).enabled]
        parallel = bool(cfg.performance['parallel']) and ctx.network_allowed
        net_rules = [r for r in rules if r.uses_network] if parallel else []
        local_rules = [r for r in rules if r not in net_rules]
        futures = {}
        extra_futures = []
        if parallel:
            pool = self._get_pool(cfg)
            for rule in net_rules:
                futures[pool.submit(self._safe_run, rule, ctx, cfg)] = rule
            for fn, args in (extra_jobs or []):
                extra_futures.append(pool.submit(fn, *args))
        findings: list[Finding] = []
        errors: list[str] = []
        for rule in local_rules:
            found, err = self._safe_run(rule, ctx, cfg)
            findings.extend(found)
            if err:
                errors.append(err)
        timeout = float(cfg.performance['rule_timeout_seconds'])
        if futures:
            done, pending = wait(list(futures), timeout=timeout)
            for fut in done:
                found, err = fut.result()
                findings.extend(found)
                if err:
                    errors.append(err)
            for fut in pending:
                fut.cancel()
                errors.append(f'{futures[fut].id}: timed out')
        extras = []
        if parallel:
            for fut in extra_futures:
                try:
                    extras.append(fut.result(timeout=timeout))
                except Exception:  # noqa: BLE001  includes timeout
                    extras.append(None)
        else:
            for fn, args in (extra_jobs or []):
                try:
                    extras.append(fn(*args))
                except Exception:  # noqa: BLE001
                    extras.append(None)
        return findings, errors, [r.id for r in rules], extras

    def _aggregate(self, findings: list[Finding], kind: str, cfg: EngineConfig
                   ) -> tuple[list[Finding], float, float, float, str | None]:
        '''Apply grouping, correlations, sensitivity. Returns
        (findings, total_points, rule_score, effective_score, floor).'''
        best: dict[str, Finding] = {}
        for f in findings:
            if f.group and (f.group not in best or f.points > best[f.group].points):
                best[f.group] = f
        counted = [f if not f.group or best[f.group] is f else replace(f, points=0.0)
                   for f in findings]
        codes = {f.code for f in findings}
        for c in cfg.correlations:
            if all(code in codes for code in c['codes']):
                counted.append(Finding(
                    rule_id='correlation.' + c['id'], code='correlation.' + c['id'],
                    title=c['title'], detail=c['detail'], points=float(c['points']),
                    category=kind, floor=c['floor']))
        floor = _max_floor(counted)
        total = sum(f.points for f in counted) * cfg.multiplier
        th = cfg.thresholds
        rule_score = min(total / float(th['max_points']), 1.0)
        score = rule_score
        if floor == 'Phishing':
            score = max(score, float(th['phishing']))
        elif floor == 'Suspicious':
            score = max(score, float(th['suspicious']))
        counted.sort(key=lambda f: (-f.points, f.title))
        return counted, total, rule_score, score, floor

    def _report(self, kind: str, findings: list[Finding], part: _Partial, cfg: EngineConfig,
                t0: float, **extra: Any) -> ScanReport:
        counted, total, rule_score, score, floor = self._aggregate(findings, kind, cfg)
        report = ScanReport(
            kind=kind, findings=counted, total_points=total, rule_score=rule_score, score=score,
            floor=floor, decision=verdict_for(rule_score, floor, cfg.thresholds),
            listed=part.listed, resolved_url=part.resolved_url, redirect_chain=part.chain,
            errors=part.errors, notes=part.notes, rules_run=part.ran,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        for k, v in extra.items():
            setattr(report, k, v)
        return report

    # ---- URL ---------------------------------------------------------------------------------
    def _scan_url_core(self, raw: str, cfg: EngineConfig, matcher: BrandMatcher, offline: bool,
                       allow_expand: bool) -> _Partial:
        part = _Partial()
        limit = int(cfg.limits['max_url_chars'])
        if len(raw) > limit:
            raw = raw[:limit]
            part.notes.append(f'URL longer than {limit} characters; only the start was checked')
        info = parse_url(raw)
        host_forms = {info.host, info.host_ascii}
        th_max = float(cfg.thresholds['max_points'])

        if any(_domain_listed(h, cfg.deny_domains) for h in host_forms):
            part.listed = 'denylist'
            part.findings.append(Finding(
                'list.denylist', 'list.denylist', 'On your blacklist',
                f'{safe_text(info.host)} is on the blacklist you maintain.', th_max, 'url',
                floor='Phishing', evidence=info.host))
            return part
        if any(_domain_listed(h, cfg.allow_domains) for h in host_forms):
            part.listed = 'allowlist'
            return part

        net_ok = bool(cfg.network['enabled']) and not offline
        ctx = ScanContext('url', cfg, matcher, self._net, net_ok, url=info)

        jobs = []
        s_rule = cfg.rule('url.shortener')
        want_expand = (allow_expand and net_ok and cfg.network['expand_shorteners']
                       and s_rule.enabled and s_rule.params['expand'] and info.host
                       and not info.is_ip and info.registrable in cfg.set_of('shorteners'))
        if want_expand:
            jobs.append((self._net.expand, (info.url,)))

        findings, errors, ran, extras = self._run_rules(ctx, 'url', cfg, jobs)
        part.findings, part.errors, part.ran = findings, errors, ran
        if not info.host:
            part.findings.append(Finding(
                'url.parse', 'url.no_host', 'No valid host name',
                'No usable host name could be found in the address.', th_max, 'url',
                floor='Phishing'))

        if want_expand:
            res = extras[0] if extras else None
            if res is None:
                part.errors.append('url.shortener: expansion timed out')
            elif res.error:
                part.findings.append(Finding(
                    'url.shortener', 'shortener.unresolved', 'Could not follow the short link',
                    'The destination could not be revealed (' + safe_text(res.error, 60) + '). '
                    'Treat it with extra care.', 0.0, 'url'))
            elif res.final_url and res.final_url != info.url:
                dest = self._scan_url_core(res.final_url, cfg, matcher, offline, False)
                part.resolved_url, part.chain = res.final_url, res.hops
                part.errors.extend(dest.errors)
                if dest.listed == 'denylist':
                    part.listed = 'denylist'
                part.findings.extend(
                    replace(f, title='Destination: ' + f.title,
                            group=('dest:' + f.group) if f.group else None)
                    for f in dest.findings)
        return part

    def scan_url(self, raw: str, *, offline: bool = False) -> ScanReport:
        '''Analyse one URL with the rules only (no AI). ``offline=True`` forbids any network
        lookup regardless of the config.'''
        t0 = time.perf_counter()
        cfg, matcher = self._rt
        text = ((raw or '')[: int(cfg.limits['max_input_chars'])]).strip()
        pieces = text.split()
        notes = []
        if len(pieces) > 1:
            notes.append('input has spaces, only the first part was checked')
        part = self._scan_url_core(pieces[0] if pieces else '', cfg, matcher, offline, True)
        part.notes = notes + part.notes
        report = self._report('url', part.findings, part, cfg, t0)
        if part.listed == 'allowlist':
            report.decision, report.score, report.rule_score = 'Safe', 0.0, 0.0
        return report

    # ---- email -------------------------------------------------------------------------------
    def scan_email(self, raw: str, *, offline: bool = False) -> ScanReport:
        '''Analyse a pasted message or full .eml source with the rules only (no AI).'''
        t0 = time.perf_counter()
        cfg, matcher = self._rt
        parsed = parse_email(raw, cfg.limits)
        net_ok = bool(cfg.network['enabled']) and not offline
        ctx = ScanContext('email', cfg, matcher, self._net, net_ok, email=parsed)
        findings, errors, ran, _ = self._run_rules(ctx, 'email', cfg)
        part = _Partial(errors=errors, ran=ran)
        th_max = float(cfg.thresholds['max_points'])

        if parsed.from_domain and _domain_listed(parsed.from_domain, cfg.deny_senders):
            part.listed = 'denylist'
            findings.append(Finding(
                'list.denylist', 'list.denylist', 'Sender is on your blacklist',
                f'{safe_text(parsed.from_domain)} is on the sender blacklist you maintain.',
                th_max, 'email', floor='Phishing', evidence=parsed.from_domain))

        link_count = 0
        if cfg.email['scan_links'] and cfg.email['max_links'] > 0:
            link_findings, link_count = self._scan_links(parsed, cfg, matcher, offline, part)
            findings.extend(link_findings)

        examined = bool(parsed.links or parsed.has_headers or parsed.attachments or findings)
        return self._report('email', findings, part, cfg, t0, body_text=parsed.visible_text,
                            examined=examined, link_count=link_count)

    def _scan_links(self, parsed, cfg: EngineConfig, matcher: BrandMatcher, offline: bool,
                    part: _Partial) -> tuple[list[Finding], int]:
        '''Run the URL rules over each link. The riskiest link's findings count in full (scaled by
        email.link_weight); other links only contribute their hard-rule floors.'''
        weight = float(cfg.email['link_weight'])
        net_links = bool(cfg.email['network_on_links'])
        seen: dict[str, tuple[float, list[Finding], str]] = {}
        scanned = 0
        for link in parsed.links[: int(cfg.email['max_links'])]:
            href = link.href.strip()
            if not href or href.lower().startswith(_LINK_SKIP) or href in seen:
                continue
            scanned += 1
            sub = self._scan_url_core(href, cfg, matcher, offline or not net_links, net_links)
            part.errors.extend(sub.errors)
            if sub.listed == 'allowlist' or not sub.findings:
                seen[href] = (0.0, [], href)
                continue
            counted, total, *_ = self._aggregate(sub.findings, 'url', cfg)
            seen[href] = (total, counted, href)
        flagged = [(t, fs, h) for t, fs, h in seen.values() if fs]
        if not flagged:
            return [], scanned
        flagged.sort(key=lambda x: -x[0])
        _, best_findings, best_href = flagged[0]
        host = parse_url(best_href).host or 'link'
        out = [replace(f, title='Link: ' + f.title, points=f.points * weight,
                       group=('link:' + f.group) if f.group else None,
                       evidence=f.evidence or safe_text(host))
               for f in best_findings if f.points > 0 or f.floor]
        for _, fs, h in flagged[1:]:
            for f in fs:
                if f.floor:  # a hard rule on ANY link still applies
                    out.append(replace(f, title='Link: ' + f.title, points=0.0,
                                       group=None, evidence=f.evidence or safe_text(h, 60)))
        if len(flagged) > 1:
            part.notes.append(f'{len(flagged) - 1} other link(s) also triggered warnings')
        return out, scanned
