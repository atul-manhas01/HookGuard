# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- The modular rule engine in `hookguard/detection/` is now used by `detector.py`: 23 switchable
  URL and email rules, hard-rule floors, correlations and a JSON config (`config/detection_rules.json`).
- Optional network lookups (short-link HEAD expansion, TLS probe, domain age), off by default, with an
  SSRF guard.
- `Verdict.report`, `Verdict.model_probability` and `Verdict.rule_score` for the dashboard.
- 228 tests for the engine, config, network layer, integration, robustness and privacy.
- `docs/IMPLEMENTATION_PLAN.md`.

### Changed
- A hard rule can no longer be lowered by the AI model.
- Email checks now run every header, attachment and link rule, not only the link rules.
- `decide()` reads its thresholds from the detection config.

### Fixed
- Hosts with invalid characters (`%%%%`, NUL, `<`) were scored Safe.
- A `floor` set in the JSON had no effect on rules without a built-in strong signal.
- Hyphen-chained keyword domains and generic-greeting-plus-pressure emails scored Safe.
- Literal bidi / zero-width characters removed from source files; `ruff check .` is clean again.

## [0.1.0] - 2026-11-29

### Added
- URL rule engine with plain-English reasons: raw IP hosts, `@` in the URL, punycode,
  link shorteners, risky TLDs, brand names on unrelated domains, deep subdomains,
  non-standard ports, and more.
- Weighted score and three verdicts: Safe, Suspicious, Phishing.
- Email check using a Hugging Face model, plus analysis of every link in the text.
- Fallback to link-only analysis, or an Unknown verdict, when the email model cannot load.
- Streamlit interface.
- Opt-in CSV logging that stores hashes instead of raw input.
- `check_labels.py` to verify the URL model before enabling it.
- Test suite and GitHub Actions workflow (lint and tests on Python 3.10 and 3.12).

### Security
- The app listens on 127.0.0.1 only and has no public share link.
- Checked URLs are shown as plain text so they cannot be clicked by accident.
- Logging is off by default and guards against spreadsheet-formula injection.
