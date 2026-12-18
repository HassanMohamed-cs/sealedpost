"""Runs the Certificate Authority on the server.

The CA's logic (making keys, signing, checking) is in ca/authority.py and is
written by hand. This file only calls it, stores what it returns, and turns
problems into clear messages for the app and the admin panel.
"""

from ca import authority

from . import db


class CAError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


_last_error: str | None = None


def _err(e: Exception) -> str:
    return str(e) or type(e).__name__


def ensure_ca() -> tuple[dict, str]:
    """Return (ca_certificate, ca_private_key), creating the CA the first time."""
    global _last_error
    if not authority.implemented:
        raise CAError(503, "The server's Certificate Authority is not written yet (ca/authority.py)")
    existing = db.get_ca()
    if existing:
        return existing
    try:
        certificate, private_key = authority.create_ca()
    except Exception as e:
        _last_error = f"create_ca failed: {_err(e)}"
        raise CAError(500, f"The Certificate Authority could not start: {_err(e)}") from None
    db.save_ca(certificate, private_key)
    _last_error = None
    return certificate, private_key


def status() -> dict:
    """For the admin panel. Never includes the CA's private key."""
    info = {"implemented": authority.implemented, "ready": False, "error": None,
            "name": authority.CA_NAME, "certificate": None}
    if authority.implemented:
        try:
            info["certificate"] = ensure_ca()[0]
            info["ready"] = True
        except CAError as e:
            info["error"] = e.detail
    return info


def ca_certificate() -> dict:
    return ensure_ca()[0]


def _expired(cert: dict) -> bool:
    try:
        return authority.parse(cert["not_after"]) <= authority.now()
    except Exception:
        return True


def certify(username: str, public_key: str) -> dict:
    """Give `username` a certificate for `public_key` (re-using a still-valid one)."""
    ca_cert, ca_key = ensure_ca()
    public_key = public_key.strip()
    if not public_key:
        raise CAError(400, "Empty public key")
    if db.key_was_revoked(username, public_key):
        raise CAError(409, "This key's certificate was revoked. Create a new key pair.")
    current = db.active_certificate(username)
    if current and current["public_key"] == public_key and not _expired(current["certificate"]):
        return current["certificate"]

    serial = db.reserve_serial(username, public_key)
    try:
        cert = authority.issue_certificate(username, public_key, serial, ca_cert, ca_key)
    except Exception as e:
        db.discard_serial(serial)
        raise CAError(500, f"The Certificate Authority failed to issue a certificate: {_err(e)}") from None
    if not isinstance(cert, dict) or cert.get("subject") != username or cert.get("serial") != serial \
            or cert.get("public_key") != public_key:
        db.discard_serial(serial)
        raise CAError(500, "The Certificate Authority returned a certificate with the wrong "
                           "subject, serial or public key")
    db.store_certificate(serial, username, cert)
    return cert


def certificate_of(username: str) -> dict | None:
    current = db.active_certificate(username)
    if not current or _expired(current["certificate"]):
        return None
    return current["certificate"]
