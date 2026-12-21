"""SQLite storage for the SealedPost server.

The server never sees plaintext: it only stores whatever "payload" the
clients send it (ciphertext once the crypto team's algorithms are plugged in).
"""

import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "chat.db"

_lock = threading.Lock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    salt          TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    username   TEXT NOT NULL REFERENCES users(username),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sender     TEXT NOT NULL REFERENCES users(username),
    recipient  TEXT NOT NULL REFERENCES users(username),
    algorithm  TEXT NOT NULL,
    payload    TEXT NOT NULL,
    created_at TEXT NOT NULL,
    read_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender, recipient);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ca_state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    certificate TEXT NOT NULL,          -- the CA's own certificate (JSON)
    private_key TEXT NOT NULL,          -- the CA's private key: never leaves the server
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
    serial      INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    certificate TEXT,                   -- JSON, NULL while being issued
    issued_at   TEXT NOT NULL,
    expires_at  TEXT,
    status      TEXT NOT NULL DEFAULT 'issuing'   -- issuing | active | replaced | revoked
);
CREATE INDEX IF NOT EXISTS idx_certificates_user ON certificates(username);
CREATE TABLE IF NOT EXISTS handshakes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sender     TEXT NOT NULL,
    recipient  TEXT NOT NULL,
    algorithm  TEXT NOT NULL,
    data       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered  INTEGER NOT NULL DEFAULT 0
);
"""

with _lock:
    _conn.executescript(SCHEMA)
    # Columns added after the first version: add them to older databases.
    _cols = {r["name"] for r in _conn.execute("PRAGMA table_info(users)")}
    if "is_admin" not in _cols:
        _conn.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
    if "disabled" not in _cols:
        _conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
    # Make sure there is always an admin: the oldest account gets the role.
    if not _conn.execute("SELECT 1 FROM users WHERE is_admin = 1").fetchone():
        _conn.execute("""UPDATE users SET is_admin = 1 WHERE username =
                         (SELECT username FROM users ORDER BY created_at, rowid LIMIT 1)""")
    _conn.commit()


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _query(sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    with _lock:
        rows = _conn.execute(sql, params).fetchall()
        _conn.commit()
        return rows


def _execute(sql: str, params: tuple = ()) -> int:
    with _lock:
        cur = _conn.execute(sql, params)
        _conn.commit()
        return cur.lastrowid


# ---------------------------------------------------------------- passwords
# Standard library PBKDF2 so passwords are not stored in plain text on disk.
# The crypto team can swap this for their own hash function later.

def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


# ---------------------------------------------------------------- users

def create_user(username: str, display_name: str, password: str) -> bool:
    if get_user(username):
        return False
    salt = secrets.token_hex(16)
    first_account = not _query("SELECT 1 FROM users LIMIT 1")
    _execute(
        """INSERT INTO users (username, display_name, password_hash, salt, created_at, is_admin)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (username, display_name, _hash_password(password, salt), salt, now(), int(first_account)),
    )
    return True


def get_user(username: str) -> sqlite3.Row | None:
    rows = _query("SELECT * FROM users WHERE username = ?", (username,))
    return rows[0] if rows else None


def check_password(username: str, password: str) -> bool:
    user = get_user(username)
    if not user:
        return False
    return secrets.compare_digest(user["password_hash"], _hash_password(password, user["salt"]))


def list_users() -> list[sqlite3.Row]:
    return _query("SELECT username, display_name FROM users WHERE disabled = 0 "
                  "ORDER BY display_name COLLATE NOCASE")


# ---------------------------------------------------------------- sessions

def create_session(username: str) -> str:
    token = secrets.token_hex(24)
    _execute("INSERT INTO sessions VALUES (?, ?, ?)", (token, username, now()))
    return token


def user_for_token(token: str) -> str | None:
    rows = _query(
        """SELECT s.username FROM sessions s JOIN users u ON u.username = s.username
           WHERE s.token = ? AND u.disabled = 0""",
        (token,),
    )
    return rows[0]["username"] if rows else None


def delete_session(token: str) -> None:
    _execute("DELETE FROM sessions WHERE token = ?", (token,))


# ---------------------------------------------------------------- messages

def add_message(sender: str, recipient: str, algorithm: str, payload: str) -> dict:
    created = now()
    msg_id = _execute(
        "INSERT INTO messages (sender, recipient, algorithm, payload, created_at) VALUES (?, ?, ?, ?, ?)",
        (sender, recipient, algorithm, payload, created),
    )
    return {
        "id": msg_id, "sender": sender, "recipient": recipient, "algorithm": algorithm,
        "payload": payload, "created_at": created, "read_at": None,
    }


def conversation(user_a: str, user_b: str) -> list[dict]:
    rows = _query(
        """SELECT * FROM messages
           WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)
           ORDER BY id""",
        (user_a, user_b, user_b, user_a),
    )
    return [dict(r) for r in rows]


def mark_read(reader: str, sender: str) -> list[int]:
    """Mark every unread message from `sender` to `reader` as read; return their ids."""
    rows = _query(
        "SELECT id FROM messages WHERE sender = ? AND recipient = ? AND read_at IS NULL",
        (sender, reader),
    )
    ids = [r["id"] for r in rows]
    if ids:
        _execute(
            "UPDATE messages SET read_at = ? WHERE sender = ? AND recipient = ? AND read_at IS NULL",
            (now(), sender, reader),
        )
    return ids


def conversations_for(username: str) -> list[dict]:
    """One entry per chat partner: their last message and how many are unread."""
    rows = _query(
        """SELECT m.* FROM messages m
           JOIN (SELECT CASE WHEN sender = ? THEN recipient ELSE sender END AS peer,
                        MAX(id) AS last_id
                 FROM messages WHERE sender = ? OR recipient = ?
                 GROUP BY peer) last ON m.id = last.last_id
           ORDER BY m.id DESC""",
        (username, username, username),
    )
    result = []
    for r in rows:
        peer = r["recipient"] if r["sender"] == username else r["sender"]
        unread = _query(
            "SELECT COUNT(*) AS n FROM messages WHERE sender = ? AND recipient = ? AND read_at IS NULL",
            (peer, username),
        )[0]["n"]
        result.append({"peer": peer, "last_message": dict(r), "unread": unread})
    return result


# ---------------------------------------------------------------- settings

def get_setting(key: str, default: str | None = None) -> str | None:
    rows = _query("SELECT value FROM settings WHERE key = ?", (key,))
    return rows[0]["value"] if rows else default


def set_setting(key: str, value: str) -> None:
    _execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, value))


def server_id() -> str:
    """A permanent ID for this server (made once, kept in the database).

    The server's IP address can change (DHCP); this ID doesn't, so apps can
    recognise the same server at a new address and keep their keys for it.
    """
    value = get_setting("server_id")
    if not value:
        import secrets
        value = secrets.token_hex(8)
        set_setting("server_id", value)
    return value


def encryption_enabled() -> bool:
    """The admin's on/off switch for end-to-end encryption (off on a new database)."""
    return get_setting("encryption_enabled", "0") == "1"


def set_encryption_enabled(enabled: bool) -> None:
    set_setting("encryption_enabled", "1" if enabled else "0")


# ---------------------------------------------------------------- certificate authority
# The CA itself is in ca/authority.py; this only stores its output.

def get_ca() -> tuple[dict, str] | None:
    rows = _query("SELECT certificate, private_key FROM ca_state WHERE id = 1")
    return (json.loads(rows[0]["certificate"]), rows[0]["private_key"]) if rows else None


def save_ca(certificate: dict, private_key: str) -> None:
    _execute("INSERT INTO ca_state VALUES (1, ?, ?, ?)", (json.dumps(certificate), private_key, now()))


def reserve_serial(username: str, public_key: str) -> int:
    """Book the next serial number before the CA signs."""
    return _execute("INSERT INTO certificates (username, public_key, issued_at) VALUES (?, ?, ?)",
                    (username, public_key, now()))


def discard_serial(serial: int) -> None:
    _execute("DELETE FROM certificates WHERE serial = ? AND status = 'issuing'", (serial,))


def store_certificate(serial: int, username: str, certificate: dict) -> None:
    """Save an issued certificate; the user's previous one becomes 'replaced'."""
    with _lock:
        _conn.execute("UPDATE certificates SET status = 'replaced' WHERE username = ? AND status = 'active'",
                      (username,))
        _conn.execute("UPDATE certificates SET certificate = ?, expires_at = ?, status = 'active' WHERE serial = ?",
                      (json.dumps(certificate), str(certificate.get("not_after", "")), serial))
        _conn.commit()


def active_certificate(username: str) -> dict | None:
    rows = _query("SELECT * FROM certificates WHERE username = ? AND status = 'active' "
                  "ORDER BY serial DESC LIMIT 1", (username,))
    if not rows:
        return None
    row = dict(rows[0])
    row["certificate"] = json.loads(row["certificate"])
    return row


def key_was_revoked(username: str, public_key: str) -> bool:
    return bool(_query("SELECT 1 FROM certificates WHERE username = ? AND public_key = ? "
                       "AND status = 'revoked'", (username, public_key)))


def list_certificates() -> list[dict]:
    rows = _query("SELECT serial, username, public_key, issued_at, expires_at, status "
                  "FROM certificates WHERE status != 'issuing' ORDER BY serial DESC")
    return [dict(r) for r in rows]


def revoke_certificate(serial: int) -> str | None:
    """Revoke an active certificate; return its owner, or None if there was nothing to revoke."""
    rows = _query("SELECT username FROM certificates WHERE serial = ? AND status = 'active'", (serial,))
    if not rows:
        return None
    _execute("UPDATE certificates SET status = 'revoked' WHERE serial = ?", (serial,))
    return rows[0]["username"]


# ---------------------------------------------------------------- handshakes
# Key-exchange messages (e.g. Diffie-Hellman public values). Stored so they
# reach the other user even if they are offline at the time.

def add_handshake(sender: str, recipient: str, algorithm: str, data: str) -> dict:
    created = now()
    hs_id = _execute(
        "INSERT INTO handshakes (sender, recipient, algorithm, data, created_at) VALUES (?, ?, ?, ?, ?)",
        (sender, recipient, algorithm, data, created),
    )
    return {"id": hs_id, "sender": sender, "recipient": recipient,
            "algorithm": algorithm, "data": data, "created_at": created}


def pending_handshakes(recipient: str) -> list[dict]:
    rows = _query(
        "SELECT * FROM handshakes WHERE recipient = ? AND delivered = 0 ORDER BY id", (recipient,)
    )
    return [dict(r) for r in rows]


def mark_handshake_delivered(hs_id: int) -> None:
    _execute("UPDATE handshakes SET delivered = 1 WHERE id = ?", (hs_id,))


# ---------------------------------------------------------------- admin

def is_admin(username: str) -> bool:
    user = get_user(username)
    return bool(user and user["is_admin"])


def admin_users() -> list[dict]:
    rows = _query(
        """SELECT u.username, u.display_name, u.created_at, u.is_admin, u.disabled,
                  (SELECT COUNT(*) FROM messages WHERE sender = u.username)    AS sent,
                  (SELECT COUNT(*) FROM messages WHERE recipient = u.username) AS received,
                  (SELECT MAX(created_at) FROM messages WHERE sender = u.username) AS last_message,
                  (SELECT MAX(created_at) FROM sessions WHERE username = u.username) AS last_login
           FROM users u ORDER BY u.created_at, u.rowid"""
    )
    return [dict(r) for r in rows]


def admin_stats() -> dict:
    return {
        "users": _query("SELECT COUNT(*) AS n FROM users")[0]["n"],
        "disabled": _query("SELECT COUNT(*) AS n FROM users WHERE disabled = 1")[0]["n"],
        "messages": _query("SELECT COUNT(*) AS n FROM messages")[0]["n"],
        "messages_today": _query(
            "SELECT COUNT(*) AS n FROM messages WHERE created_at >= ?", (now()[:10],))[0]["n"],
        "certificates": _query("SELECT COUNT(*) AS n FROM certificates WHERE status = 'active'")[0]["n"],
    }


def recent_messages(limit: int = 50) -> list[dict]:
    """What the server actually stores: metadata plus the payload as received."""
    rows = _query("SELECT * FROM messages ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]


def set_disabled(username: str, disabled: bool) -> None:
    _execute("UPDATE users SET disabled = ? WHERE username = ?", (int(disabled), username))


def set_admin(username: str, admin: bool) -> None:
    _execute("UPDATE users SET is_admin = ? WHERE username = ?", (int(admin), username))


def reset_password(username: str, password: str) -> None:
    salt = secrets.token_hex(16)
    _execute("UPDATE users SET password_hash = ?, salt = ? WHERE username = ?",
             (_hash_password(password, salt), salt, username))


def delete_sessions(username: str) -> None:
    _execute("DELETE FROM sessions WHERE username = ?", (username,))


def ensure_default_admin() -> None:
    """On an empty database, create the default admin account (username admin, password admin)."""
    if not _query("SELECT 1 FROM users LIMIT 1"):
        create_user(DEFAULT_ADMIN_USERNAME, "Admin", DEFAULT_ADMIN_PASSWORD)  # first account => admin


DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "admin"


def delete_user(username: str) -> None:
    with _lock:
        for sql in (
            "DELETE FROM messages WHERE sender = ? OR recipient = ?",
            "DELETE FROM handshakes WHERE sender = ? OR recipient = ?",
        ):
            _conn.execute(sql, (username, username))
        for table in ("sessions", "certificates", "users"):
            _conn.execute(f"DELETE FROM {table} WHERE username = ?", (username,))
        _conn.commit()


ensure_default_admin()
