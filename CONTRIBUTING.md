# Contributing to HookGuard

Thanks for helping. HookGuard is a small project, so the process is light.

## Set up

```bash
python -m venv .venv
# Windows (Command Prompt):  .venv\Scripts\activate.bat
# macOS / Linux:             source .venv/bin/activate
pip install -r requirements-dev.txt
```

You only need PyTorch to run the email model. The tests mock the models and run without it.

## Before you open a pull request

```bash
ruff check .
pytest -q
```

Both must pass. CI runs the same two commands on Python 3.10 and 3.12.

## Ground rules

- **Every rule change needs a test.** Add a case to the matching `tests/test_detection_*.py` file that fails before your change and passes after.
- **Explain false positives and false negatives.** If you tune a rule, say which input was wrongly flagged or missed.
- **Keep the reasons readable.** Each rule adds a plain-English reason that is shown to the user.
- **Privacy first.** Do not add logging that stores raw inputs. Do not put real emails, links or personal data in tests, issues or screenshots.
- **Keep it local.** The app must not send user input to any outside service.

## Where things live

- `hookguard/detection/`: the rule engine; `url_rules.py` and `email_rules.py` hold one class per rule, `default_rules.json` holds points, lists and brands
- `hookguard/rules.py`: legacy URL heuristics (kept for backward compatibility)
- `hookguard/detector.py`: combines rules and models into a verdict
- `hookguard/models.py`: Hugging Face model loading
- `app.py`: the Streamlit interface

## Commit messages

Short and in the present tense, for example `Add shortener rule for rb.gy`.
