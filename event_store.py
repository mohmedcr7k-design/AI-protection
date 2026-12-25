import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "data" / "sentinel.db"


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_store():
    with _connect() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                method TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                suspicious INTEGER NOT NULL,
                finding_types TEXT NOT NULL
            )
        """)


def save_event(method: str, analysis: dict):
    # Store a minimal summary only. Never persist request paths, query strings,
    # user-agent values, credentials, or request bodies.
    finding_types = [item["type"] for item in analysis.get("findings", [])]
    with _connect() as connection:
        connection.execute(
            """INSERT INTO security_events
               (created_at, method, risk_level, suspicious, finding_types)
               VALUES (?, ?, ?, ?, ?)""",
            (
                datetime.now(timezone.utc).isoformat(),
                method.upper(),
                analysis.get("risk_level", "low"),
                int(bool(analysis.get("suspicious"))),
                json.dumps(finding_types),
            ),
        )


def list_events(limit: int = 20):
    safe_limit = max(1, min(int(limit), 100))
    with _connect() as connection:
        rows = connection.execute(
            """SELECT id, created_at, method, risk_level, suspicious, finding_types
               FROM security_events ORDER BY id DESC LIMIT ?""",
            (safe_limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "created_at": row["created_at"],
            "method": row["method"],
            "risk_level": row["risk_level"],
            "suspicious": bool(row["suspicious"]),
            "finding_types": json.loads(row["finding_types"]),
        }
        for row in rows
    ]
