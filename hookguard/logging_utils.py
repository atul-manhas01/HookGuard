'''Opt-in, privacy-friendly CSV logging (off unless HOOKGUARD_LOG=1).'''
from __future__ import annotations

import csv
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

FIELDS = ['timestamp_utc', 'input_type', 'input_sha256', 'input_preview', 'decision', 'score']


def _cell(value: str) -> str:
    value = ' '.join(value.split())  # no newlines or tabs
    # a leading = + - @ can run as a formula in Excel, so prefix an apostrophe (chr 39)
    return chr(39) + value if value.startswith(('=', '+', '-', '@')) else value


def log_check(input_type: str, text: str, decision: str, score: float) -> None:
    if os.getenv('HOOKGUARD_LOG', '0') != '1':
        return
    path = Path(os.getenv('HOOKGUARD_LOG_PATH', 'logs/hookguard_log.csv'))
    preview = text[:80] if os.getenv('HOOKGUARD_LOG_PREVIEW', '0') == '1' else ''
    path.parent.mkdir(parents=True, exist_ok=True)
    new_file = not path.exists() or path.stat().st_size == 0
    with path.open('a', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(FIELDS)
        w.writerow([
            datetime.now(timezone.utc).isoformat(timespec='seconds'),
            input_type,
            hashlib.sha256(text.encode('utf-8')).hexdigest(),
            _cell(preview),
            decision,
            f'{score:.3f}',
        ])
