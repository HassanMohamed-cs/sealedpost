"""Encrypts what the app keeps on this device, using the team's own algorithms.

    log-in password --PBKDF2--> key that locks the data key
    data key (random) --HKDF--> AES-256 key + HMAC key
    each stored value  = nonce + AES-256-CTR ciphertext + HMAC-SHA256 tag

The password is never stored. Each value's tag also covers its name, so values
cannot be changed or swapped around in the file without being noticed.
"""

import base64
import hashlib
import hmac
import secrets

from algorithms import primitives as P

ROUNDS = 600_000
TAG_BYTES = 32


class WrongPassword(Exception):
    pass


class Tampered(Exception):
    pass


class _Box:
    """Encrypt-then-MAC with one key."""

    def __init__(self, key: bytes, purpose: str) -> None:
        material = P.hkdf(key, P.AES_KEY_BYTES + 32, f"SealedPost vault|{purpose}".encode())
        self._enc, self._mac = material[:P.AES_KEY_BYTES], material[P.AES_KEY_BYTES:]

    def _tag(self, name: str, ct: bytes) -> bytes:
        label = name.encode()
        return P.hmac_sha256(self._mac, len(label).to_bytes(4, "big") + label + ct)

    def seal(self, name: str, text: str) -> str:
        ct = P.aes_encrypt(self._enc, text.encode("utf-8"))
        return base64.b64encode(ct + self._tag(name, ct)).decode()

    def open(self, name: str, sealed: str) -> str:
        raw = base64.b64decode(sealed)
        ct, tag = raw[:-TAG_BYTES], raw[-TAG_BYTES:]
        if not hmac.compare_digest(tag, self._tag(name, ct)):
            raise Tampered(f"the stored value {name!r} was changed or belongs to another key")
        return P.aes_decrypt(self._enc, ct).decode("utf-8")


def _password_box(password: str, salt: str, rounds: int) -> _Box:
    return _Box(hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), rounds), "lock")


class Vault:
    def __init__(self, data_key: bytes) -> None:
        self._data_key = data_key
        box = _Box(data_key, "data")
        self.seal, self.open = box.seal, box.open

    @classmethod
    def create(cls) -> "Vault":
        return cls(secrets.token_bytes(32))

    def lock(self, password: str) -> dict:
        """The header saved in the file: the data key, encrypted under the password."""
        salt = secrets.token_hex(16)
        return {"kdf": "PBKDF2-HMAC-SHA256", "rounds": ROUNDS, "salt": salt,
                "data_key": _password_box(password, salt, ROUNDS).seal("data_key", self._data_key.hex())}

    @classmethod
    def unlock(cls, header: dict, password: str) -> "Vault":
        try:
            box = _password_box(password, header["salt"], int(header["rounds"]))
            return cls(bytes.fromhex(box.open("data_key", header["data_key"])))
        except Tampered:
            raise WrongPassword from None
