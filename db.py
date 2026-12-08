#!/usr/bin/env python3
"""SQLite store for URL Safety Checker results."""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "url_checks.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS checks (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               url TEXT, host TEXT, scheme TEXT,
               score INTEGER, verdict TEXT,
               checked_at TEXT DEFAULT (datetime('now')))"""
    )
    conn.commit()
    return conn


def save_check(result, path=None):
    """Insert one analyzed URL result. Returns the new row id."""
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO checks (url, host, scheme, score, verdict)"
        " VALUES (?, ?, ?, ?, ?)",
        (result["url"], result.get("host", ""), result.get("scheme", ""),
         result["score"], result["verdict"]))
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def list_checks(limit=200, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, url, host, scheme, score, verdict, checked_at"
        " FROM checks ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    cols = ["id", "url", "host", "scheme", "score", "verdict", "checked_at"]
    return [dict(zip(cols, r)) for r in rows]


def stats(path=None):
    conn = get_db(path)
    total = conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
    by_verdict = dict(conn.execute(
        "SELECT verdict, COUNT(*) FROM checks GROUP BY verdict").fetchall())
    conn.close()
    return {"total": total, "by_verdict": by_verdict}


def clear_all(path=None):
    conn = get_db(path)
    conn.execute("DELETE FROM checks")
    conn.commit()
    conn.close()
