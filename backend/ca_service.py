"""The chat server's link to the Certificate Authority (a separate program, ca/).

Only the admin panel uses this: to show the CA's status, and to list and revoke
certificates. Apps talk to the CA directly. The chat server never holds the
CA's private key and cannot issue certificates.
"""

import os
from pathlib import Path
from urllib.parse import urlparse

import requests

TOKEN_PATH = Path(__file__).resolve().parent.parent / "ca" / "data" / "admin_token"


class CAError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def ca_url() -> str:
    return os.environ.get("SEALEDPOST_CA_URL", "http://127.0.0.1:8001").rstrip("/")


def address_for_apps() -> dict:
    """Where apps find the CA: normally on the same computer as this server."""
    u = urlparse(ca_url())
    if u.hostname in ("127.0.0.1", "localhost"):
        return {"ca_port": u.port or 80, "ca_url": None}
    return {"ca_port": None, "ca_url": ca_url()}


def _token() -> str:
    try:
        return os.environ.get("SEALEDPOST_CA_ADMIN_TOKEN") or TOKEN_PATH.read_text(encoding="ascii").strip()
    except OSError:
        return ""


def _call(method: str, path: str):
    try:
        r = requests.request(method, ca_url() + path, headers={"X-CA-Admin": _token()}, timeout=5)
    except requests.RequestException:
        raise CAError(503, "The Certificate Authority is not running (start it with start-ca)") from None
    try:
        data = r.json()
    except ValueError:
        raise CAError(502, "The Certificate Authority sent an unexpected answer") from None
    if not r.ok:
        raise CAError(r.status_code, str(data.get("detail", "The Certificate Authority refused the request")))
    return data


def status() -> dict:
    info = {"ready": False, "error": None, "name": None, "not_after": None, "fingerprint": None}
    try:
        info.update(_call("GET", "/status"))
        _call("GET", "/admin/certificates")  # is this server allowed to manage it?
        info["ready"] = True
    except CAError as e:
        info["error"] = e.detail
    return info


def list_certificates() -> list[dict]:
    return _call("GET", "/admin/certificates")


def revoke(serial: int) -> str:
    return _call("POST", f"/admin/revoke/{serial}")["username"]


def revoke_user(username: str) -> None:
    _call("POST", f"/admin/revoke-user/{username}")
