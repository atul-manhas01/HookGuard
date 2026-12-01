"""Privacy-preserving SQLite history for HookGuard scans."""
from __future__ import annotations
import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "hookguard_history.sqlite3"

def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp_utc TEXT NOT NULL,
        input_type TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        decision TEXT NOT NULL,
        score REAL NOT NULL,
        rule_count INTEGER NOT NULL DEFAULT 0,
        elapsed_ms REAL NOT NULL DEFAULT 0
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(timestamp_utc)")
    conn.commit()
    return conn

def record_scan(input_type: str, raw_input: str, decision: str, score: float,
                rule_count: int = 0, elapsed_ms: float = 0.0) -> None:
    fingerprint = hashlib.sha256(raw_input.encode("utf-8", errors="replace")).hexdigest()
    with _connect() as conn:
        conn.execute("""INSERT INTO scans
            (timestamp_utc,input_type,input_sha256,decision,score,rule_count,elapsed_ms)
            VALUES (?,?,?,?,?,?,?)""",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), input_type,
             fingerprint, decision, float(score), int(rule_count), float(elapsed_ms)))

def fetch_scans(limit: int = 500) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                            (max(1, min(int(limit), 5000)),)).fetchall()
    return [dict(row) for row in rows]

def clear_history() -> int:
    with _connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        conn.execute("DELETE FROM scans")
        conn.commit()
    return int(count)
