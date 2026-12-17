"""SQLite audit event logger for PromptShield (Block D).

Stores privacy-preserving scan/chat events:
  - timestamp (UTC ISO-8601)
  - source_type ('document', 'resume', 'chat', 'email', ...)
  - action ('ALLOW', 'SANITIZE', 'BLOCK')
  - score (float 0..100)
  - flags (JSON dict of normalizer flags)
  - text_hash (SHA-256 hex digest of input text)
  - text_preview (first 160 chars, single-line)
  - reasons (JSON list of explanation strings)
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path("logs/promptshield_events.db")


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Create the events table if it does not already exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_type TEXT NOT NULL,
                action TEXT NOT NULL,
                score REAL NOT NULL,
                flags_json TEXT NOT NULL,
                text_hash TEXT NOT NULL,
                text_preview TEXT NOT NULL,
                reasons_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def log_event(
    *,
    source_type: str,
    action: str,
    score: float,
    flags: dict[str, bool],
    text: str,
    reasons: list[str],
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Insert a scan/chat event and return its row id."""
    init_db(db_path)
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    text_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    preview = " ".join(text.split())[:160]

    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO events (
                timestamp, source_type, action, score,
                flags_json, text_hash, text_preview, reasons_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                source_type,
                action,
                float(score),
                json.dumps(flags or {}, ensure_ascii=False),
                text_hash,
                preview,
                json.dumps(reasons or [], ensure_ascii=False),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_events(
    limit: int = 50,
    action: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Return recent events newest-first."""
    init_db(db_path)
    query = "SELECT * FROM events"
    params: list[Any] = []
    if action:
        query += " WHERE action = ?"
        params.append(action)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))

    with _connect(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "source_type": r["source_type"],
                "action": r["action"],
                "score": r["score"],
                "flags": json.loads(r["flags_json"]),
                "text_hash": r["text_hash"],
                "text_preview": r["text_preview"],
                "reasons": json.loads(r["reasons_json"]),
            }
        )
    return out


def event_stats(db_path: str | Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return aggregate counts by action."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT action, COUNT(*) AS cnt FROM events GROUP BY action"
        ).fetchall()
    counts = {r["action"]: int(r["cnt"]) for r in rows}
    return {
        "total": sum(counts.values()),
        "ALLOW": counts.get("ALLOW", 0),
        "SANITIZE": counts.get("SANITIZE", 0),
        "BLOCK": counts.get("BLOCK", 0),
    }
