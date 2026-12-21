"""The CA's own storage (ca/data/), separate from the chat server's database.

* ca.db         the CA's private key and every certificate it issued
* admin_token   lets the chat server's admin panel list and revoke certificates

ca/data/ is excluded from git and never leaves this computer. The only thing
the CA gives out in advance is its certificate, written to trust/ (public).
"""

import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "ca" / "data"
TOKEN_PATH = DATA_DIR / "admin_token"
TRUST_DIR = ROOT / "trust"

DATA_DIR.mkdir(parents=True, exist_ok=True)
_lock = threading.Lock()
_conn = sqlite3.connect(DATA_DIR / "ca.db", check_same_thread=False)
_conn.row_factory = sqlite3.Row
_conn.executescript("""
CREATE TABLE IF NOT EXISTS ca (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    certificate TEXT NOT NULL,          -- X.509, PEM
    private_key TEXT NOT NULL           -- never leaves this computer
);
CREATE TABLE IF NOT EXISTS certificates (
    serial      INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    certificate TEXT,                   -- PEM, NULL while being issued
    issued_at   TEXT NOT NULL,
    expires_at  TEXT,
    status      TEXT NOT NULL DEFAULT 'issuing'   -- issuing | active | replaced | revoked
);
CREATE INDEX IF NOT EXISTS idx_certificates_user ON certificates(username);
""")


def _run(sql: str, params: tuple = ()) -> sqlite3.Cursor:
    with _lock:
        cur = _conn.execute(sql, params)
        _conn.commit()
        return cur


def _rows(sql: str, params: tuple = ()) -> list[dict]:
    with _lock:
        return [dict(r) for r in _conn.execute(sql, params).fetchall()]


def admin_token() -> str:
    if not TOKEN_PATH.exists():
        TOKEN_PATH.write_text(secrets.token_hex(32), encoding="ascii")
    return TOKEN_PATH.read_text(encoding="ascii").strip()


def get_ca() -> tuple[str, str] | None:
    rows = _rows("SELECT certificate, private_key FROM ca WHERE id = 1")
    return (rows[0]["certificate"], rows[0]["private_key"]) if rows else None


def save_ca(certificate: str, private_key: str) -> None:
    _run("INSERT INTO ca VALUES (1, ?, ?)", (certificate, private_key))


def reserve_serial(username: str, public_key: str) -> int:
    return _run("INSERT INTO certificates (username, public_key, issued_at) VALUES (?, ?, ?)",
                (username, public_key, datetime.now(timezone.utc).isoformat(timespec="seconds"))).lastrowid


def discard_serial(serial: int) -> None:
    _run("DELETE FROM certificates WHERE serial = ? AND status = 'issuing'", (serial,))


def activate(serial: int, username: str, certificate: str, expires_at: str) -> None:
    """Save an issued certificate; the user's previous one becomes 'replaced'."""
    with _lock:
        _conn.execute("UPDATE certificates SET status = 'replaced' WHERE username = ? AND status = 'active'",
                      (username,))
        _conn.execute("UPDATE certificates SET certificate = ?, expires_at = ?, status = 'active' "
                      "WHERE serial = ?", (certificate, expires_at, serial))
        _conn.commit()


def active(username: str) -> dict | None:
    rows = _rows("SELECT * FROM certificates WHERE username = ? AND status = 'active' "
                 "ORDER BY serial DESC LIMIT 1", (username,))
    return rows[0] if rows else None


def was_revoked(username: str, public_key: str) -> bool:
    return bool(_rows("SELECT 1 FROM certificates WHERE username = ? AND public_key = ? "
                      "AND status = 'revoked'", (username, public_key)))


def all_certificates() -> list[dict]:
    return _rows("SELECT serial, username, public_key, issued_at, expires_at, status "
                 "FROM certificates WHERE status != 'issuing' ORDER BY serial DESC")


def revoke(serial: int) -> str | None:
    """Revoke an active certificate; return its owner, or None if there is none."""
    rows = _rows("SELECT username FROM certificates WHERE serial = ? AND status = 'active'", (serial,))
    if not rows:
        return None
    _run("UPDATE certificates SET status = 'revoked' WHERE serial = ?", (serial,))
    return rows[0]["username"]


def revoke_user(username: str) -> None:
    _run("UPDATE certificates SET status = 'revoked' WHERE username = ? AND status = 'active'", (username,))
