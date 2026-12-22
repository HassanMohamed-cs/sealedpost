"""The Certificate Authority's HTTP API. Runs as its own program:  python -m ca

    GET  /status                      is the CA running, and its fingerprint
    POST /enroll   {"csr": PEM}       first certificate for a key
    POST /renew    {"csr": PEM}       new certificate for a key whose old one expired
    GET  /certificates/{username}     a user's current certificate
    /admin/...                        list and revoke, for the chat server's admin panel

Enrolling needs the user's log-in token. The CA asks the chat server who the
token belongs to, and only certifies that identity.
"""

import hmac
import os

import requests
from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

from . import authority, store, x509

CHAT_SERVER = os.environ.get("SEALEDPOST_SERVER_URL", "http://127.0.0.1:8000")

app = FastAPI(title="SealedPost Certificate Authority")


class CAKeyMissing(Exception):
    """Devices already trust a CA, but this computer doesn't have its private key."""


def ensure_ca(new_ca: bool = False) -> tuple[str, str]:
    """Return (certificate, private key), creating the CA the first time.

    The certificate is also written to trust/, the folder every device needs a
    copy of before it can check anyone's certificate. If trust/ already holds a
    CA, a second one is only created on purpose (new_ca): no device would trust it.
    """
    ca = store.get_ca()
    if ca is None:
        existing = sorted(p.name for p in store.TRUST_DIR.glob("*.pem"))
        if existing and not new_ca:
            raise CAKeyMissing(", ".join(existing))
        ca = authority.create_ca()
        store.save_ca(*ca)
    path = store.TRUST_DIR / f"sealedpost-ca-{x509.fingerprint(ca[0])[:8]}.pem"
    if not path.exists():
        store.TRUST_DIR.mkdir(exist_ok=True)
        path.write_text(ca[0], encoding="ascii", newline="\n")
    return ca


class CsrBody(BaseModel):
    csr: str = Field(min_length=1, max_length=20000)


def requester(authorization: str = Header(default="")) -> str:
    """The user this request comes from, as confirmed by the chat server."""
    if not authorization:
        raise HTTPException(401, "Not logged in")
    try:
        r = requests.get(CHAT_SERVER + "/session", headers={"Authorization": authorization}, timeout=5)
    except requests.RequestException:
        raise HTTPException(503, "The CA cannot reach the chat server to check your log-in") from None
    if r.status_code != 200:
        raise HTTPException(401, "Not logged in")
    return r.json()["username"]


def _accept(csr: str, username: str) -> str:
    try:
        public_key = authority.check_csr(csr, username)
    except PermissionError as e:
        raise HTTPException(403, str(e)) from None
    except authority.RequestRefused as e:
        raise HTTPException(400, str(e)) from None
    if store.was_revoked(username, public_key):
        raise HTTPException(409, "This key's certificate was revoked. Create a new key pair.")
    return public_key


def _issue(username: str, public_key: str) -> str:
    ca_certificate, ca_private_key = ensure_ca()
    serial = store.reserve_serial(username, public_key)
    try:
        cert = authority.issue_certificate(username, public_key, serial, ca_certificate, ca_private_key)
    except Exception as e:
        store.discard_serial(serial)
        raise HTTPException(500, f"The CA failed to issue a certificate: {e}") from None
    store.activate(serial, username, cert, x509.parse_certificate(cert)["not_after"])
    return cert


@app.get("/status")
def status():
    cert = ensure_ca()[0]
    info = x509.parse_certificate(cert)
    return {"app": "SealedPost CA", "name": info["subject"], "not_after": info["not_after"],
            "fingerprint": x509.fingerprint(cert)}


@app.post("/enroll", status_code=201)
def enroll(body: CsrBody, response: Response, me: str = Depends(requester)):
    public_key = _accept(body.csr, me)
    current = store.active(me)
    if current and current["public_key"] == public_key and not authority.is_expired(current["certificate"]):
        response.status_code = 200  # already certified: return the same certificate
        return {"certificate": current["certificate"]}
    return {"certificate": _issue(me, public_key)}


@app.post("/renew", status_code=201)
def renew(body: CsrBody, response: Response, me: str = Depends(requester)):
    public_key = _accept(body.csr, me)
    current = store.active(me)
    if not current or current["public_key"] != public_key:
        raise HTTPException(404, "There is no certificate for this key to renew. Enroll instead.")
    if not authority.needs_renewal(current["certificate"]):
        response.status_code = 200  # too early: the current one is still good
        return {"certificate": current["certificate"]}
    return {"certificate": _issue(me, public_key)}


@app.get("/certificates/{username}")
def certificate(username: str):
    username = username.lower()
    current = store.active(username)
    if not current:
        raise HTTPException(404, f"{username} has no valid certificate yet (they need to log in once)")
    if authority.is_expired(current["certificate"]):
        raise HTTPException(404, f"{username}'s certificate has expired (it is renewed when they log in)")
    return {"certificate": current["certificate"]}


# ---------------------------------------------------------------- for the admin panel

def admin(x_ca_admin: str = Header(default="")) -> None:
    if not hmac.compare_digest(x_ca_admin.encode(), store.admin_token().encode()):
        raise HTTPException(403, "Only the chat server's admin panel can do this")


@app.get("/admin/certificates", dependencies=[Depends(admin)])
def list_certificates():
    return store.all_certificates()


@app.post("/admin/revoke/{serial}", dependencies=[Depends(admin)])
def revoke(serial: int):
    owner = store.revoke(serial)
    if owner is None:
        raise HTTPException(404, "No active certificate with that serial")
    return {"username": owner}


@app.post("/admin/revoke-user/{username}", dependencies=[Depends(admin)])
def revoke_user(username: str):
    store.revoke_user(username.lower())
    return {"ok": True}
