"""Per-user data kept on this device only (never sent to the server):

* my RSA key pair (the private key never leaves this device) and my certificate
* per-chat sessions: the AES/HMAC keys agreed by each Diffie-Hellman exchange
* plaintext of messages already decrypted / sent
* pinned chats

Keys, sessions and message texts are encrypted with a key that only the log-in
password opens (see vault.py).
"""

import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from .vault import Vault, WrongPassword


DATA_DIR = Path(__file__).resolve().parent / "data"
SETTINGS_PATH = DATA_DIR / "settings.json"


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)  # only this user account may read it (Mac)
    tmp.replace(path)


def load_settings() -> dict:
    return _read_json(SETTINGS_PATH)


def save_settings(**values) -> None:
    data = load_settings()
    data.update(values)
    _write_json(SETTINGS_PATH, data)


def _url_key(server_url: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", urlparse(server_url).netloc or server_url)


class LocalStore:
    """Raises WrongPassword if this device's data was locked with another password.

    account (when the account was created) tells an account from a deleted one with
    the same username, whose data is set aside instead of being opened.
    """

    def __init__(self, server_url: str, username: str, password: str, server_id: str | None = None,
                 old_password: str | None = None, account: str | None = None,
                 just_signed_up: bool = False) -> None:
        # Files are named after the server's permanent ID, not its address: the
        # server's IP can change, and the keys must still be found afterwards.
        legacy = DATA_DIR / f"{_url_key(server_url)}__{username}.json"
        self.path = DATA_DIR / f"server-{server_id}__{username}.json" if server_id else legacy
        if server_id and not self.path.exists() and legacy.exists():
            legacy.replace(self.path)  # data saved by an older version, under the address
        self.data = _read_json(self.path)
        saved_for = self.data.get("account")  # missing in files from older versions
        if self.data and account and (saved_for != account if saved_for else just_signed_up):
            self._start_over(server_url, username, server_id)
        old_plain = None
        if self.data.get("vault"):
            try:
                self.vault = Vault.unlock(self.data["vault"], password if old_password is None else old_password)
            except WrongPassword:
                if saved_for or not account or not self._older_than(account):
                    raise
                self._start_over(server_url, username, server_id)
        if self.data.get("vault"):
            if old_password is not None:
                self.data["vault"] = self.vault.lock(password)
        else:
            old_plain, self.data = self.data, {}  # new, or saved unencrypted by an older version
            self.vault = Vault.create()
            self.data["vault"] = self.vault.lock(password)
        for key, default in (("keys", {}), ("certificates", {}), ("sessions", {}),
                             ("handshake_started", []), ("plaintexts", {}), ("pinned", []), ("peers", {})):
            self.data.setdefault(key, default)
        self._private: dict[str, str] = {}       # opened private keys
        self._sessions: dict[str, dict] = {}     # opened sessions
        self._saved: dict[str, str] = {}         # their text as last encrypted
        if old_plain:
            self._import_unencrypted(old_plain)
        tagged = self.data.get("account") == account
        if account:
            self.data["account"] = account
        if old_plain or old_password is not None or not tagged:
            self.save()

    def _start_over(self, server_url: str, username: str, server_id: str | None) -> None:
        self.set_aside(server_url, username, server_id)
        self.data = {}

    def _older_than(self, account: str) -> bool:
        """Was this file last written before the account was even created?"""
        return self.path.stat().st_mtime < datetime.fromisoformat(account).timestamp()

    def _import_unencrypted(self, old: dict) -> None:
        for alg, pair in old.get("keys", {}).items():
            self.set_keys(alg, pair["public"], pair["private"])
        self._sessions = dict(old.get("sessions", {}))
        for msg_id, text in old.get("plaintexts", {}).items():
            self.set_plaintext(int(msg_id), text)
        self.data["handshake_started"] = old.get("handshake_started", [])
        self.data["pinned"] = old.get("pinned", [])

    @staticmethod
    def set_aside(server_url: str, username: str, server_id: str | None) -> None:
        """Keep a file that can't be opened under another name, so a new one can start."""
        path = DATA_DIR / (f"server-{server_id}__{username}.json" if server_id
                           else f"{_url_key(server_url)}__{username}.json")
        path.replace(path.with_name(f"{path.stem}.locked-{int(time.time())}.json"))

    def save(self) -> None:
        for key, session in self._sessions.items():
            text = json.dumps(session)
            if self._saved.get(key) != text:  # encrypt again only what changed
                self.data["sessions"][key] = self.vault.seal(f"session|{key}", text)
                self._saved[key] = text
        _write_json(self.path, self.data)

    # keys and certificate --------------------------------------------------------
    def keys(self, algorithm: str) -> dict | None:
        pair = self.data["keys"].get(algorithm)
        if pair is None:
            return None
        if algorithm not in self._private:
            self._private[algorithm] = self.vault.open(f"private_key|{algorithm}", pair["private"])
        return {"public": pair["public"], "private": self._private[algorithm]}

    def set_keys(self, algorithm: str, public: str, private: str) -> None:
        self._private[algorithm] = private
        self.data["keys"][algorithm] = {
            "public": public, "private": self.vault.seal(f"private_key|{algorithm}", private)}
        self.data["certificates"].pop(algorithm, None)  # it was for the previous key

    def certificate(self, algorithm: str) -> str | None:
        return self.data["certificates"].get(algorithm)

    def set_certificate(self, algorithm: str, certificate: str) -> None:
        self.data["certificates"][algorithm] = certificate

    # sessions ----------------------------------------------------------------
    def session(self, peer: str, algorithm: str) -> dict:
        key = f"{peer}|{algorithm}"
        if key not in self._sessions:
            sealed = self.data["sessions"].get(key)
            text = self.vault.open(f"session|{key}", sealed) if sealed else "{}"
            self._sessions[key] = json.loads(text)
            self._saved[key] = text
        return self._sessions[key]

    def handshake_started(self, peer: str, algorithm: str) -> bool:
        return f"{peer}|{algorithm}" in self.data["handshake_started"]

    def mark_handshake_started(self, peer: str, algorithm: str, started: bool = True) -> None:
        key = f"{peer}|{algorithm}"
        lst = self.data["handshake_started"]
        if started and key not in lst:
            lst.append(key)
        elif not started and key in lst:
            lst.remove(key)

    def restart_session(self, peer: str, algorithm: str) -> None:
        """Forget the current session key (old keys stay, so old messages still open)."""
        session = self.session(peer, algorithm)
        session.pop("current", None)
        session.pop("pending", None)
        self.mark_handshake_started(peer, algorithm, False)

    def peer_account_changed(self, peer: str, account: str) -> bool:
        """Remember which account `peer` is. True if it isn't the one we knew."""
        if self.data["peers"].get(peer) == account:
            return False
        self.data["peers"][peer] = account
        return True

    # plaintext cache -----------------------------------------------------------
    def plaintext(self, msg_id: int) -> str | None:
        sealed = self.data["plaintexts"].get(str(msg_id))
        return self.vault.open(f"message|{msg_id}", sealed) if sealed is not None else None

    def set_plaintext(self, msg_id: int, text: str) -> None:
        self.data["plaintexts"][str(msg_id)] = self.vault.seal(f"message|{msg_id}", text)

    # preferences ---------------------------------------------------------------
    def is_pinned(self, peer: str) -> bool:
        return peer in self.data["pinned"]

    def toggle_pin(self, peer: str) -> None:
        if peer in self.data["pinned"]:
            self.data["pinned"].remove(peer)
        else:
            self.data["pinned"].append(peer)
        self.save()

