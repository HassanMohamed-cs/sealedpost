import json
import secrets
from datetime import datetime, timedelta, timezone

from algorithms import primitives

from . import x509

CA_NAME = "SealedPost CA"
CA_VALIDITY_DAYS = 3650
USER_VALIDITY_DAYS = 365
RENEW_WINDOW_DAYS = 30
MIN_KEY_BITS = 2048
# device clocks are never exactly in sync
CLOCK_SKEW = timedelta(minutes=10)


class RequestRefused(ValueError):
    pass


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse(text: str) -> datetime:
    return datetime.fromisoformat(text)


def create_ca() -> tuple[str, str]:
    ca_public, ca_private = primitives.rsa_generate_keypair()
    start = now()
    certificate = x509.build_certificate(
        serial=secrets.randbits(63) | 1, subject=CA_NAME, public_key=ca_public, issuer=CA_NAME,
        not_before=start, not_after=start + timedelta(days=CA_VALIDITY_DAYS), is_ca=True,
        issuer_public_key=ca_public, issuer_private_key=ca_private)
    return certificate, ca_private


def create_csr(username: str, public_key: str, private_key: str) -> str:
    return x509.build_csr(username, public_key, private_key)


def check_csr(csr: str, username: str) -> str:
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
    try:
        ca = x509.parse_certificate(certificate)
        return (ca["is_ca"] and ca["subject"] == ca["issuer"] and _in_date(ca)
                and primitives.rsa_verify(ca["public_key"], ca["signed"], ca["signature"]))
    except Exception:
        return False


def verify_certificate(certificate: str, ca_certificate: str) -> bool:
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
