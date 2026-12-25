import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = "/tmp/sentinel.db" if os.environ.get("VERCEL") else str(Path(__file__).parent / "data" / "sentinel.db")
DB_PATH = Path(os.environ.get("SENTINEL_DB_PATH", DEFAULT_DB_PATH)).expanduser()


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_store():
    with _connect() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT,
                created_at TEXT NOT NULL,
                method TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                suspicious INTEGER NOT NULL,
                finding_types TEXT NOT NULL,
                route_category TEXT NOT NULL DEFAULT 'page',
                response_status INTEGER,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            )
        """)
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(security_events)")
        }
        # Safely upgrade databases created by earlier prototype versions.
        if "tenant_id" not in columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN tenant_id TEXT")
        if "route_category" not in columns:
            connection.execute(
                "ALTER TABLE security_events ADD COLUMN route_category TEXT NOT NULL DEFAULT 'page'"
            )
        if "response_status" not in columns:
            connection.execute(
                "ALTER TABLE security_events ADD COLUMN response_status INTEGER"
            )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_tenant_id_id "
            "ON security_events(tenant_id, id DESC)"
        )


def save_event(
    tenant_id: str,
    method: str,
    analysis: dict,
    route_category: str = "page",
    response_status: int | None = None,
):
    # Store a minimal summary only. Never persist paths, query strings,
    # user-agent values, credentials, or request bodies.
    finding_types = [item["type"] for item in analysis.get("findings", [])]
    with _connect() as connection:
        connection.execute(
            """INSERT INTO security_events
               (tenant_id, created_at, method, risk_level, suspicious,
                finding_types, route_category, response_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                tenant_id,
                datetime.now(timezone.utc).isoformat(),
                method.upper(),
                analysis.get("risk_level", "low"),
                int(bool(analysis.get("suspicious"))),
                json.dumps(finding_types),
                route_category,
                response_status,
            ),
        )


def list_events(tenant_id: str, limit: int = 20):
    safe_limit = max(1, min(int(limit), 100))
    with _connect() as connection:
        rows = connection.execute(
            """SELECT id, created_at, method, risk_level, suspicious,
                      finding_types, route_category, response_status
               FROM security_events
               WHERE tenant_id = ?
               ORDER BY id DESC LIMIT ?""",
            (tenant_id, safe_limit),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "created_at": row["created_at"],
            "method": row["method"],
            "risk_level": row["risk_level"],
            "suspicious": bool(row["suspicious"]),
            "finding_types": json.loads(row["finding_types"]),
            "route_category": row["route_category"],
            "response_status": row["response_status"],
        }
        for row in rows
    ]
