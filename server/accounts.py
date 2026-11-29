"""
User accounts and login sessions, stored in the scan database.

Passwords are hashed with werkzeug's scrypt. Sessions are random tokens: the
browser holds the token in an HttpOnly cookie, and only its SHA-256 is stored
here, so a leaked database can't be replayed as live sessions. Logging out
deletes the row, so a stolen cookie stops working too.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta

from werkzeug.security import check_password_hash, generate_password_hash

import db

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
USERNAME_RULE = "3-32 characters: letters, numbers, '.', '_' or '-'"
MIN_PASSWORD_LENGTH = 8
# scrypt hashes the whole input, so bound it to keep a huge "password" from
# being a cheap way to burn server CPU.
MAX_PASSWORD_LENGTH = 256
SESSION_LIFETIME = timedelta(days=30)

# Checked against when the username doesn't exist, so a login for an unknown
# user takes as long as one with a wrong password and doesn't reveal which.
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))


class UsernameTaken(Exception):
    pass


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_account(username: str, password: str, path: str | None = None) -> int:
    """Create an account and return its id.

    The first account ever created also takes ownership of any targets left
    unowned by the migration from the pre-accounts database.
    """
    password_hash = generate_password_hash(password)
    with db._connect(path) as conn:
        first = conn.execute("SELECT 1 FROM account LIMIT 1").fetchone() is None
        try:
            cur = conn.execute(
                "INSERT INTO account (username, password_hash, created_at) "
                "VALUES (?, ?, ?)",
                (username, password_hash, db._now()),
            )
        except db.sqlite3.IntegrityError as e:
            raise UsernameTaken(username) from e
        user_id = cur.lastrowid
        if first:
            conn.execute(
                "UPDATE target SET user_id = ? WHERE user_id IS NULL", (user_id,)
            )
    return user_id


def authenticate(username: str, password: str, path: str | None = None) -> dict | None:
    """Return {"id", "username"} if *password* is right for *username*.

    Usernames match case-insensitively; the returned one is as registered.
    """
    with db._connect(path) as conn:
        row = conn.execute(
            "SELECT id, username, password_hash FROM account WHERE username = ?",
            (username,),
        ).fetchone()
    if row is None:
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    return {"id": row["id"], "username": row["username"]}


def create_session(user_id: int, path: str | None = None) -> str:
    """Start a session for *user_id* and return its token (for the cookie)."""
    token = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    with db._connect(path) as conn:
        # Opportunistic cleanup, so expired sessions don't pile up forever.
        conn.execute("DELETE FROM session WHERE expires_at < ?", (now.isoformat(),))
        conn.execute(
            "INSERT INTO session (token_hash, user_id, created_at, expires_at) "
            "VALUES (?, ?, ?, ?)",
            (
                _hash_token(token),
                user_id,
                now.isoformat(),
                (now + SESSION_LIFETIME).isoformat(),
            ),
        )
    return token


def session_user(token: str | None, path: str | None = None) -> dict | None:
    """Return {"id", "username"} for a live session token, or None."""
    if not token:
        return None
    with db._connect(path) as conn:
        row = conn.execute(
            "SELECT a.id, a.username FROM session s "
            "JOIN account a ON a.id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires_at > ?",
            (_hash_token(token), datetime.now(UTC).isoformat()),
        ).fetchone()
    return dict(row) if row else None


def delete_session(token: str | None, path: str | None = None) -> None:
    if not token:
        return
    with db._connect(path) as conn:
        conn.execute("DELETE FROM session WHERE token_hash = ?", (_hash_token(token),))
