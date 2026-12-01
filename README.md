# HookGuard

Check a suspicious link or email before you click. HookGuard runs on your own computer,
shows **why** it reached a verdict, and does not send what you paste to anyone.

## Screenshots

docs/screenshot.png

## Features

- **Transparent URL rules.** Each rule that fires adds a plain-English reason, such as
  "host is a raw IP address" or "uses the brand name paypal on an unrelated domain".
- **Three verdicts.** Safe, Suspicious or Phishing, with a risk score from 0 to 1.
- **Email and message check.** A Hugging Face model scores the text, the headers, attachments and every
  link are checked with the rules, and hard rules can never be overridden by the model.
- **Runs on modest hardware.** The email model is loaded only when needed. If it cannot load
  (for example, out of memory), HookGuard still checks the links in the email.
- **Private by default.** Local-only server, no public link, logging off. When logging is on,
  inputs are stored as hashes.

## Install

You need Python 3.10 to 3.12 (64-bit) and about 1.5 GB of free disk space for PyTorch and the models.

**Windows (Command Prompt)**
```
git clone https://github.com/atul-manhas01/HookGuard.git
cd hookguard
py -3.12 -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
```

**macOS / Linux**
```bash
git clone https://github.com/atul-manhas01/HookGuard.git
cd hookguard
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Optional: copy `.env.example` to `.env` to change settings.

## Usage

```
streamlit run app.py
```

Your browser opens at http://localhost:8501. Choose **URL** or **Email/Message**, paste, and click **Check**.

The first email check downloads the email model (about 268 MB) and is slow once.

Example results with the URL model off:

| URL | Verdict |
|---|---|
| `https://www.google.com` | Safe |
| `http://192.168.0.1/bank/login` | Suspicious |
| `http://paypa1-account-verify.top/update` | Phishing |
| `https://paypal.com.secure-login.example.xyz/verify` | Phishing |

## How it decides

HookGuard combines a **rule engine** (`hookguard/detection/`, 23 switchable rules) with the **AI models**.

* Each rule that fires adds points and a plain-English reason. Points are divided by `thresholds.max_points`
  (default 10) and capped at 1. A score of 0.65 or more is **Phishing**, 0.40 or more is **Suspicious**.
* **Hard rules** can force a verdict by themselves, whatever the score. For example a brand name in the
  subdomain of an unrelated domain (`paypal.com.evil.com`), a link whose text shows `paypal.com` but goes
  elsewhere, or an attachment named `invoice.pdf.exe`. The AI model can raise a verdict but never lower a
  hard rule.
* **URLs.** If the URL model is on, `score = weight x rules + (1 - weight) x model`, then hard rules apply.
* **Emails.** `score = max(model, rules)`, then hard rules apply. Every link in the message is also checked
  with the URL rules. If the model cannot load, the rules decide alone; with nothing to check the result is
  **Unknown**.

### What is checked

| URL rules | Email rules |
|---|---|
| IDN homograph attacks (look-alike letters from other alphabets) | SPF / DKIM / DMARC results and alignment |
| Brand in the subdomain of another domain | Reply-To different from From |
| Suspicious TLDs, more so with a brand name | Missing, malformed or future-dated Received headers |
| URL longer than 75 characters | Newly registered sender domain (optional lookup) |
| Many hyphens, underscores, or `@` in the address | Free mailbox posing as a company or executive |
| Raw IP addresses, including decimal / hex / octal forms | Urgency phrases, generic greetings |
| "https" faked in the domain; bad certificates (optional lookup) | Visible link text different from the real link |
| Brand + login / verify / update / secure / account | Executable and double-extension attachments |
| URL shorteners, with the real destination revealed by a HEAD request (optional lookup) | Base64 / hex encoded content, embedded login forms |

### Changing the rules (no coding)

Edit `config/detection_rules.json`. Every rule can be switched off (`"enabled": false`), made stricter or
looser (`"points"`), or made a hard rule (`"floor": "Phishing"`). `sensitivity` can be `low`, `balanced`
or `high`. `allowlist` and `denylist` hold domains you always trust or always block. Anything you leave out
keeps its default; mistakes are reported with the exact setting that is wrong. All settings are explained in
`hookguard/detection/default_rules.json`.

### Optional lookups (off by default)

Short-link expansion, the certificate check and the domain-age check contact other servers, so they are off
and nothing you check leaves your computer. To use them set `network.enabled` to `true` in the config and
switch on the individual features. Requests refuse private and internal addresses, follow at most 5
redirects, and send no cookies.

## Configuration

Set these in `.env` or as environment variables. Server address and port are in `.streamlit/config.toml`.

| Variable | Default | Meaning |
|---|---|---|
| `HOOKGUARD_USE_URL_MODEL` | `0` | `1` = also use the URL model |
| `HOOKGUARD_URL_PHISH_LABEL` | `LABEL_1` | Which model label means phishing |
| `HOOKGUARD_RULE_WEIGHT` | `0.5` | Rules' share of the URL score when the model is on |
| `HOOKGUARD_URL_MODEL` | see `models.py` | Hugging Face ID of the URL model |
| `HOOKGUARD_EMAIL_MODEL` | see `models.py` | Hugging Face ID of the email model |
| `HOOKGUARD_LOG` | `0` | `1` = write `logs/hookguard_log.csv` |
| `HOOKGUARD_LOG_PATH` | `logs/hookguard_log.csv` | Where to write the log |
| `HOOKGUARD_LOG_PREVIEW` | `0` | `1` = also store the first 80 characters |
| `HF_TOKEN` | unset | Optional Hugging Face token |
| `HF_HUB_OFFLINE` | unset | `1` = never contact Hugging Face once models are cached |

**Low-memory machines (4 GB RAM).** Keep the URL model off, close other programs before the first
email check, and use 64-bit Python. The URL rules need almost no memory.

**Before turning the URL model on**, run `python check_labels.py`. In early testing the model labelled
nearly every URL as phishing, so it is off by default. The script shows whether it separates good and bad URLs.

## Development

```
pip install -r requirements-dev.txt
ruff check .
pytest -q
```

The tests mock the models, so they run without PyTorch. See [CONTRIBUTING.md](CONTRIBUTING.md).

```
app.py                 Streamlit interface
check_labels.py        sanity check for the URL model
config/                detection_rules.json: the file to edit to change rules
docs/                  implementation plan and known limitations
hookguard/
  detection/           the rule engine (rules, config loader, optional network lookups)
  rules.py             legacy URL heuristics (kept for backward compatibility)
  models.py            Hugging Face model loading
  detector.py          combines rules and models into a verdict
  logging_utils.py     opt-in hashed CSV logging
tests/                 pytest suite
.github/workflows/     CI (lint and tests)
```

## Limitations

HookGuard is a helper, not a guarantee. Its accuracy has not been measured on a benchmark. The rules are
heuristics, so legitimate links (some URL shorteners, for example) can look suspicious. Email checks trust the
SPF/DKIM/DMARC results your mail server recorded; HookGuard does not re-verify signatures. See
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) for the full list. When in doubt, do not click.

## Credits

HookGuard uses these models from Hugging Face, which are downloaded when first used and not bundled:

- [`cybersectony/phishing-email-detection-distilbert_v2.4.1`](https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1) (Apache-2.0)
- [`najla45/phishing_detection_fine_tuned_bert`](https://huggingface.co/najla45/phishing_detection_fine_tuned_bert) (no license stated on its page)

Built with [Streamlit](https://streamlit.io) and [Transformers](https://github.com/huggingface/transformers).

## License

[MIT](LICENSE)


## Dashboard

A standalone SOC-style Streamlit dashboard is available. See [docs/DASHBOARD.md](docs/DASHBOARD.md) for setup and privacy details.
