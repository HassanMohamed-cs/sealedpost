"""The Certificate Authority's rules: create the CA, check requests, issue, verify.

A certificate says "this RSA public key belongs to <username>". The CA signs
it, and every app checks that signature before using someone's key. A fake key
has no valid CA signature, so the app refuses it.

WHO CALLS WHAT
--------------
* create_ca()           the CA program, once, the first time it starts
* create_csr()          the app: ask for a certificate for its own key
* check_csr()           the CA: is this request genuine?
* issue_certificate()   the CA: sign a certificate for an accepted request
* verify_certificate()  every app, before trusting another user's key

Certificates are X.509 v3 and requests are PKCS#10, both as PEM text. Their
encoding is in ca/x509.py. All signatures use the team's own RSA and SHA-256.

Private keys never travel: a request carries only the public key, plus a
signature proving that the sender holds the private one.
"""

import json
import secrets
from datetime import datetime, timedelta, timezone

from algorithms import primitives

from . import x509

CA_NAME = "SealedPost CA"
CA_VALIDITY_DAYS = 3650      # the CA's own certificate
USER_VALIDITY_DAYS = 365     # user certificates
RENEW_WINDOW_DAYS = 30       # a certificate is renewed from 30 days before it expires
MIN_KEY_BITS = 2048

# Devices' clocks are never exactly in sync with the CA's. Without some slack,
# a device whose clock is even 1 second behind sees a certificate that was just
# issued as "not valid yet" and rejects it.
CLOCK_SKEW = timedelta(minutes=10)


class RequestRefused(ValueError):
    """A signing request that the CA does not accept."""


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse(text: str) -> datetime:
    return datetime.fromisoformat(text)


def create_ca() -> tuple[str, str]:
    """Create the CA. Return (ca_certificate as PEM, ca_private_key).

    The certificate is self-signed: subject and issuer are both the CA.
    """
    ca_public, ca_private = primitives.rsa_generate_keypair()
    start = now()
    certificate = x509.build_certificate(
        serial=secrets.randbits(63) | 1, subject=CA_NAME, public_key=ca_public, issuer=CA_NAME,
        not_before=start, not_after=start + timedelta(days=CA_VALIDITY_DAYS), is_ca=True,
        issuer_public_key=ca_public, issuer_private_key=ca_private)
    return certificate, ca_private


def create_csr(username: str, public_key: str, private_key: str) -> str:
    """The app's request for a certificate: its identity and public key, self-signed."""
    return x509.build_csr(username, public_key, private_key)


def check_csr(csr: str, username: str) -> str:
    """Check a request from the logged-in `username`; return the public key to certify."""
    try:
        subject, public_key, signed, signature = x509.parse_csr(csr)
        numbers = json.loads(public_key)
    except Exception:
        raise RequestRefused("The certificate signing request is malformed") from None
    if not primitives.rsa_verify(public_key, signed, signature):
        raise RequestRefused("The signing request's signature is not valid: "
                             "the sender did not prove it holds the private key")
    if subject != username:
        raise PermissionError(f"The request is for {subject!r}, but you are logged in as {username!r}")
    if numbers["n"].bit_length() < MIN_KEY_BITS or numbers["e"] < 65537:
        raise RequestRefused(f"The RSA key is too weak (at least {MIN_KEY_BITS} bits are needed)")
    return public_key


def issue_certificate(username: str, public_key: str, serial: int,
                      ca_certificate: str, ca_private_key: str) -> str:
    """Issue a certificate for a request that check_csr accepted. Returns PEM."""
    ca = x509.parse_certificate(ca_certificate)
    start = now()
    return x509.build_certificate(
        serial=serial, subject=username, public_key=public_key, issuer=ca["subject"],
        not_before=start, not_after=start + timedelta(days=USER_VALIDITY_DAYS), is_ca=False,
        issuer_public_key=ca["public_key"], issuer_private_key=ca_private_key)


def _in_date(cert: dict) -> bool:
    return parse(cert["not_before"]) - CLOCK_SKEW <= now() <= parse(cert["not_after"]) + CLOCK_SKEW


def is_expired(certificate: str) -> bool:
    return parse(x509.parse_certificate(certificate)["not_after"]) <= now()


def needs_renewal(certificate: str) -> bool:
    return (parse(x509.parse_certificate(certificate)["not_after"]) - now()).days < RENEW_WINDOW_DAYS


def is_root(certificate: str) -> bool:
    """Is this a genuine, in-date, self-signed CA certificate?"""
    try:
        ca = x509.parse_certificate(certificate)
        return (ca["is_ca"] and ca["subject"] == ca["issuer"] and _in_date(ca)
                and primitives.rsa_verify(ca["public_key"], ca["signed"], ca["signature"]))
    except Exception:
        return False


def verify_certificate(certificate: str, ca_certificate: str) -> bool:
    """Is this a genuine user certificate from our CA that is valid right now?

    `ca_certificate` must be the copy installed on this device, never one that
    was just downloaded. The caller checks separately that the subject is the
    user it wants to talk to.
    """
    try:
        cert, ca = x509.parse_certificate(certificate), x509.parse_certificate(ca_certificate)
        if not ca["is_ca"] or not _in_date(ca):
            return False
        if cert["issuer"] != ca["subject"] or cert["issuer_key_id"] != x509.key_id(ca["public_key"]):
            return False
        if cert["is_ca"] or "digital_signature" not in cert["usage"]:
            return False
        if not primitives.rsa_verify(ca["public_key"], cert["signed"], cert["signature"]):
            return False
        return _in_date(cert)
    except Exception:
        return False
