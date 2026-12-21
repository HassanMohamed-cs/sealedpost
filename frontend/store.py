"""Per-user data kept on this device only (never sent to the server):

* my RSA key pair (the private key never leaves this device)
* per-chat sessions: the AES/HMAC keys agreed by each Diffie-Hellman exchange
* plaintext of messages already decrypted / sent
* pinned chats
"""

import json
import re
from pathlib import Path
from urllib.parse import urlparse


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
    def __init__(self, server_url: str, username: str, server_id: str | None = None) -> None:
        # Files are named after the server's permanent ID, not its address: the
        # server's IP can change, and the keys must still be found afterwards.
        legacy = DATA_DIR / f"{_url_key(server_url)}__{username}.json"
        self.path = DATA_DIR / f"server-{server_id}__{username}.json" if server_id else legacy
        if server_id and not self.path.exists() and legacy.exists():
            legacy.replace(self.path)  # data saved by an older version, under the address
        self.data = _read_json(self.path)
        for key, default in (("keys", {}), ("sessions", {}), ("handshake_started", []),
                             ("plaintexts", {}), ("pinned", [])):
            self.data.setdefault(key, default)

    def save(self) -> None:
        _write_json(self.path, self.data)

    # keys ------------------------------------------------------------------
    def keys(self, algorithm: str) -> dict | None:
        return self.data["keys"].get(algorithm)

    def set_keys(self, algorithm: str, public: str, private: str) -> None:
        self.data["keys"][algorithm] = {"public": public, "private": private}

    # sessions ----------------------------------------------------------------
    def session(self, peer: str, algorithm: str) -> dict:
        return self.data["sessions"].setdefault(f"{peer}|{algorithm}", {})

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

    # plaintext cache -----------------------------------------------------------
    def plaintext(self, msg_id: int) -> str | None:
        return self.data["plaintexts"].get(str(msg_id))

    def set_plaintext(self, msg_id: int, text: str) -> None:
        self.data["plaintexts"][str(msg_id)] = text

    # preferences ---------------------------------------------------------------
    def is_pinned(self, peer: str) -> bool:
        return peer in self.data["pinned"]

    def toggle_pin(self, peer: str) -> None:
        if peer in self.data["pinned"]:
            self.data["pinned"].remove(peer)
        else:
            self.data["pinned"].append(peer)
        self.save()

