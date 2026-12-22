"""SQLite storage for scan results. All queries are parameterised."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    url_defanged TEXT NOT NULL,
    host TEXT NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_host ON scans(host);
"""


def db_path() -> Path:
    return Path(os.getenv("PHISH_DB_PATH", Path(__file__).resolve().parents[1] / "data" / "scans.db"))


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def save_scans(results: list[dict]) -> list[int]:
    """Store completed results; invalid ones are skipped. Returns new ids."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ids = []
    with closing(_connect()) as conn, conn:
        for r in results:
            if r.get("status") != "completed":
                continue
            cur = conn.execute(
                "INSERT INTO scans (created_at, url_defanged, host, score, verdict, report_json) VALUES (?,?,?,?,?,?)",
                (now, r["url_defanged"], r["host"], r["score"], r["verdict"], json.dumps(r)))
            ids.append(cur.lastrowid)
    return ids


def list_scans(limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT id, created_at, url_defanged, score, verdict FROM scans ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return json.loads(row["report_json"]) if row else None


def top_hosts(limit: int = 10) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            """SELECT host, COUNT(*) AS scans, MAX(score) AS max_score FROM scans
               WHERE host != '' GROUP BY host ORDER BY max_score DESC, scans DESC, host ASC LIMIT ?""",
            (limit,)).fetchall()
    return [dict(r) for r in rows]
