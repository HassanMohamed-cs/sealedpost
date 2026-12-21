"""SealedPost Certificate Authority (CA)  --  YOURS TO WRITE BY HAND.

WHAT THE CA DOES
----------------
Every user has an RSA key pair. The CA (running on the server) signs a
certificate that says "this RSA public key belongs to <username>". Before
two users exchange Diffie-Hellman values, each app checks the other user's
certificate with `verify_certificate`. A fake key (for example one swapped in
by someone in the middle) has no valid CA signature, so the app refuses it.

WHO CALLS WHAT
--------------
* create_ca()          the server, ONCE, the first time it starts
* issue_certificate()  the server, when a user's app asks for a certificate
                       (right after log-in, with that user's RSA public key)
* verify_certificate() every user's app, before trusting another user's key

Everything else (the HTTP endpoints, storing certificates, revoking them from
the admin panel, the app's warnings) is already written. Once your three
functions work, set `implemented = True` below.

THE CERTIFICATE
---------------
A certificate is a plain dict, sent as JSON. Use exactly these fields:

    {
      "version":    1,
      "serial":     7,                      # number given to you by the server
      "subject":    "alice",                # username the key belongs to
      "public_key": "...",                  # the user's RSA public key (string)
      "issuer":     "SealedPost CA",
      "not_before": "2026-12-18T10:00:00+00:00",   # ISO 8601, UTC
      "not_after":  "2027-12-18T10:00:00+00:00",
      "signature":  "..."                   # CA's RSA signature, as a string
    }

The CA's own certificate has the same fields, with subject == issuer
("SealedPost CA") and it is signed with the CA's own private key
(self-signed).

The signature covers every field except "signature". `signed_part(cert)`
below turns those fields into the exact bytes to hash and sign, so the
server and every app sign/verify the same bytes.

WHAT YOU CAN USE
----------------
The team's RSA and SHA-256 are reachable through algorithms/primitives.py:

    from algorithms import primitives
    primitives.rsa_generate_keypair()                 -> (public_key, private_key)
    primitives.rsa_sign(private_key, data)            -> signature bytes
    primitives.rsa_verify(public_key, data, sig)      -> True / False

(or import straight from the crypto/ package). Remember the signature is
bytes and the certificate is JSON: encode it as hex or base64 text.
"""

import json
from datetime import datetime, timedelta, timezone

from algorithms import primitives

# Set to True once create_ca, issue_certificate and verify_certificate work.
implemented = True

CA_NAME = "SealedPost CA"
CA_VALIDITY_DAYS = 3650      # the CA's own certificate
USER_VALIDITY_DAYS = 365     # user certificates

# Devices' clocks are never exactly in sync with the server's. Without some
# slack, a device whose clock is even 1 second behind sees a certificate the
# server has just issued as "not valid yet" and rejects it.
CLOCK_SKEW = timedelta(minutes=10)

FIELDS = ("version", "serial", "subject", "public_key", "issuer", "not_before", "not_after")


# ---------------------------------------------------------------- ready-made helpers

def signed_part(cert: dict) -> bytes:
    """The bytes the CA signs: every field except "signature", in a fixed order."""
    return json.dumps({k: cert[k] for k in FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(when: datetime) -> str:
    return when.isoformat(timespec="seconds")


def parse(text: str) -> datetime:
    return datetime.fromisoformat(text)


# ---------------------------------------------------------------- TODO: your CA

def create_ca() -> tuple[dict, str]:
    """Create the CA. Called once, the first time the server starts.

    Return (ca_certificate, ca_private_key):
      1. make an RSA key pair for the CA
      2. build the CA's certificate dict: serial 0, subject = issuer = CA_NAME,
         valid from now() for CA_VALIDITY_DAYS
      3. sign signed_part(cert) with the CA's private key, store it in "signature"

    The server keeps ca_private_key secret and never sends it to anyone.
    """
    ca_public, ca_private = primitives.rsa_generate_keypair()
    start = now()
    cert = {
        "version": 1,
        "serial": 0,
        "subject": CA_NAME,
        "public_key": ca_public,
        "issuer": CA_NAME,
        "not_before": iso(start),
        "not_after": iso(start + timedelta(days=CA_VALIDITY_DAYS)),
    }
    signature = primitives.rsa_sign(ca_private, signed_part(cert))
    cert["signature"] = signature.hex()
    return cert, ca_private


def issue_certificate(username: str, public_key: str, serial: int,
                      ca_certificate: dict, ca_private_key: str) -> dict:
    """Issue a certificate for `username`'s RSA `public_key`.

    The server has already checked that the request comes from the logged-in
    `username`. Build the dict (subject = username, issuer = CA_NAME, the given
    serial, valid from now() for USER_VALIDITY_DAYS), sign signed_part(cert)
    with ca_private_key and return it.
    """
    start = now()
    cert = {
        "version": 1,
        "serial": serial,
        "subject": username,
        "public_key": public_key,
        "issuer": ca_certificate["subject"],
        "not_before": iso(start),
        "not_after": iso(start + timedelta(days=USER_VALIDITY_DAYS)),
    }
    signature = primitives.rsa_sign(ca_private_key, signed_part(cert))
    cert["signature"] = signature.hex()
    return cert


def verify_certificate(cert: dict, ca_certificate: dict) -> bool:
    """Is `cert` a genuine certificate from our CA that is valid right now?

    Return True only if ALL of these hold:
      * every field in FIELDS and "signature" is present
      * cert["issuer"] == ca_certificate["subject"]
      * the signature over signed_part(cert) checks out with
        ca_certificate["public_key"]
      * not_before <= now() <= not_after  (allowing CLOCK_SKEW either way)

    Return False (don't raise) for anything wrong. The app checks separately
    that cert["subject"] is the user it is talking to, and the server tells it
    if the certificate was revoked.
    """
    try:
        for field in FIELDS + ("signature",):
            if field not in cert:
                return False
        if cert["issuer"] != ca_certificate["subject"]:
            return False
        signature = bytes.fromhex(cert["signature"])
        if not primitives.rsa_verify(ca_certificate["public_key"], signed_part(cert), signature):
            return False
        return parse(cert["not_before"]) - CLOCK_SKEW <= now() <= parse(cert["not_after"]) + CLOCK_SKEW
    except Exception:
        return False
