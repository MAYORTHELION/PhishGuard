import sqlite3
import json
from datetime import datetime


def get_db(db_path: str):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str):
    conn = get_db(db_path)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS analyses (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at  TEXT    NOT NULL,
            subject     TEXT,
            sender      TEXT,
            score       INTEGER NOT NULL,
            verdict     TEXT    NOT NULL,
            report_json TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ip_blocklist (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address  TEXT    NOT NULL UNIQUE,
            reason      TEXT,
            confidence  INTEGER DEFAULT 0,
            source      TEXT    DEFAULT 'manual',
            added_at    TEXT    NOT NULL,
            hits        INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()


def save_analysis(db_path: str, subject: str, sender: str, score: int, verdict: str, report: dict) -> int:
    conn = get_db(db_path)
    cur = conn.execute(
        "INSERT INTO analyses (created_at, subject, sender, score, verdict, report_json) VALUES (?,?,?,?,?,?)",
        (datetime.utcnow().isoformat(), subject, sender, score, verdict, json.dumps(report)),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def get_analysis(db_path: str, analysis_id: int) -> dict | None:
    conn = get_db(db_path)
    row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    conn.close()
    if not row:
        return None
    data = dict(row)
    data["report"] = json.loads(data["report_json"])
    return data


def list_analyses(db_path: str, limit: int = 50) -> list[dict]:
    conn = get_db(db_path)
    rows = conn.execute(
        "SELECT id, created_at, subject, sender, score, verdict FROM analyses ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_analysis(db_path: str, analysis_id: int):
    conn = get_db(db_path)
    conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
    conn.commit()
    conn.close()
