import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

import event_store

PASSWORD_ITERATIONS = 600_000
SESSION_HOURS = 12


def _connect():
    event_store.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(event_store.DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return salt.hex(), digest.hex()


def _verify_password(password: str, salt_hex: str, expected_hex: str) -> bool:
    _, actual = _hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(actual, expected_hex)


def initialize_auth_store():
    with _connect() as connection:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(id),
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON auth_sessions(user_id);
        """)


def create_account(company_name: str, email: str, password: str):
    user_id = secrets.token_urlsafe(16)
    tenant_id = secrets.token_urlsafe(16)
    salt, password_hash = _hash_password(password)
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as connection:
        connection.execute(
            "INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)",
            (tenant_id, company_name.strip(), now),
        )
        connection.execute(
            """INSERT INTO users
               (id, tenant_id, email, password_salt, password_hash, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (user_id, tenant_id, email.strip().lower(), salt, password_hash, now),
        )
    return {"id": user_id, "tenant_id": tenant_id, "email": email.strip().lower()}


def create_session(email: str, password: str):
    with _connect() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE email = ? COLLATE NOCASE",
            (email.strip().lower(),),
        ).fetchone()
    if not user or not _verify_password(
        password, user["password_salt"], user["password_hash"]
    ):
        return None

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=SESSION_HOURS)
    with _connect() as connection:
        connection.execute(
            """INSERT INTO auth_sessions (token_hash, user_id, expires_at, created_at)
               VALUES (?, ?, ?, ?)""",
            (token_hash, user["id"], expires.isoformat(), now.isoformat()),
        )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": SESSION_HOURS * 3600,
    }


def get_user_for_token(token: str):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as connection:
        row = connection.execute(
            """SELECT users.id, users.tenant_id, users.email
               FROM auth_sessions
               JOIN users ON users.id = auth_sessions.user_id
               WHERE auth_sessions.token_hash = ? AND auth_sessions.expires_at > ?""",
            (token_hash, now),
        ).fetchone()
    return dict(row) if row else None


def revoke_session(token: str) -> bool:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _connect() as connection:
        cursor = connection.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,)
        )
    return cursor.rowcount == 1
