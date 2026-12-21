"""X.509 certificates and PKCS#10 signing requests: encoding and parsing only.

The library asn1crypto turns fields into the standard DER bytes and back. It
does no cryptography. Every signature here is made and checked by the team's
own RSA and SHA-256 (crypto/), through algorithms/primitives.py.

Certificates and requests travel as PEM text ("-----BEGIN CERTIFICATE-----"),
so standard tools can read them too:  openssl x509 -in file.pem -text
"""

import json
from datetime import datetime

from asn1crypto import algos, core, csr, keys, pem, x509

from algorithms import primitives
from crypto.sha256 import sha256

SIGNATURE_ALGORITHM = "sha256_rsa"  # RSA PKCS#1 v1.5 with SHA-256


# ---------------------------------------------------------------- helpers

def _name(common_name: str) -> x509.Name:
    return x509.Name.build({"organization_name": "SealedPost", "common_name": common_name})


def _public_key_info(public_key: str) -> keys.PublicKeyInfo:
    """The app's key text ({"n":..., "e":...}) as a standard SubjectPublicKeyInfo."""
    numbers = json.loads(public_key)
    return keys.PublicKeyInfo.wrap(
        keys.RSAPublicKey({"modulus": numbers["n"], "public_exponent": numbers["e"]}), "rsa")


def _public_key_text(info: keys.PublicKeyInfo) -> str:
    if info.algorithm != "rsa":
        raise ValueError("not an RSA key")
    key = info["public_key"].parsed
    return json.dumps({"n": key["modulus"].native, "e": key["public_exponent"].native})


def key_id(public_key: str) -> bytes:
    """Short identifier of a key: the first 20 bytes of its SHA-256 (RFC 7093)."""
    return sha256(_public_key_info(public_key)["public_key"].contents[1:])[:20]


def _to_pem(kind: str, der: bytes) -> str:
    return pem.armor(kind, der).decode()


def _from_pem(kind: str, text: str) -> bytes:
    found, _, der = pem.unarmor(text.encode())
    if found != kind:
        raise ValueError(f"expected a {kind}, got a {found}")
    return der


def fingerprint(cert_pem: str) -> str:
    """SHA-256 of the DER certificate, as shown by openssl and browsers."""
    return sha256(_from_pem("CERTIFICATE", cert_pem)).hex()


def _algorithm() -> algos.SignedDigestAlgorithm:
    return algos.SignedDigestAlgorithm({"algorithm": SIGNATURE_ALGORITHM, "parameters": core.Null()})


# ---------------------------------------------------------------- certificates

def build_certificate(*, serial: int, subject: str, public_key: str, issuer: str,
                      not_before: datetime, not_after: datetime, is_ca: bool,
                      issuer_public_key: str, issuer_private_key: str) -> str:
    """Encode an X.509 v3 certificate, sign it with the issuer's RSA key, return PEM."""
    usage = {"key_cert_sign", "crl_sign"} if is_ca else {"digital_signature"}
    tbs = x509.TbsCertificate({
        "version": "v3",
        "serial_number": serial,
        "signature": _algorithm(),
        "issuer": _name(issuer),
        "validity": {"not_before": x509.Time({"utc_time": not_before}),
                     "not_after": x509.Time({"utc_time": not_after})},
        "subject": _name(subject),
        "subject_public_key_info": _public_key_info(public_key),
        "extensions": [
            {"extn_id": "basic_constraints", "critical": True, "extn_value": {"ca": is_ca}},
            {"extn_id": "key_usage", "critical": True, "extn_value": usage},
            {"extn_id": "key_identifier", "extn_value": key_id(public_key)},
            {"extn_id": "authority_key_identifier",
             "extn_value": {"key_identifier": key_id(issuer_public_key)}},
        ],
    })
    signature = primitives.rsa_sign(issuer_private_key, tbs.dump())
    cert = x509.Certificate({"tbs_certificate": tbs, "signature_algorithm": _algorithm(),
                             "signature_value": signature})
    return _to_pem("CERTIFICATE", cert.dump())


def parse_certificate(cert_pem: str) -> dict:
    """The fields the app needs. Raises ValueError if the text is not a certificate.

    "signed" and "signature" are the exact bytes to check with the issuer's key.
    """
    cert = x509.Certificate.load(_from_pem("CERTIFICATE", cert_pem), strict=True)
    tbs = cert["tbs_certificate"]
    if cert["signature_algorithm"]["algorithm"].native != SIGNATURE_ALGORITHM \
            or tbs["signature"]["algorithm"].native != SIGNATURE_ALGORITHM:
        raise ValueError("unexpected signature algorithm")
    known = {"basic_constraints", "key_usage", "key_identifier", "authority_key_identifier"}
    for ext in tbs["extensions"]:
        if ext["critical"].native and ext["extn_id"].native not in known:
            raise ValueError("unknown critical extension")
    constraints = cert.basic_constraints_value
    usage = cert.key_usage_value
    return {
        "version": tbs["version"].native,
        "serial": cert.serial_number,
        "subject": cert.subject.native["common_name"],
        "issuer": cert.issuer.native["common_name"],
        "public_key": _public_key_text(cert.public_key),
        "not_before": cert.not_valid_before.isoformat(),
        "not_after": cert.not_valid_after.isoformat(),
        "is_ca": bool(constraints and constraints["ca"].native),
        "usage": sorted(usage.native) if usage else [],
        "issuer_key_id": cert.authority_key_identifier or b"",
        "signed": tbs.dump(),
        "signature": cert.signature,
        "pem": cert_pem,
    }


# ---------------------------------------------------------------- signing requests (CSR)

def build_csr(subject: str, public_key: str, private_key: str) -> str:
    """A PKCS#10 request for `subject`'s key, signed with the matching private key."""
    info = csr.CertificationRequestInfo({
        "version": "v1", "subject": _name(subject),
        "subject_pk_info": _public_key_info(public_key), "attributes": [],
    })
    request = csr.CertificationRequest({
        "certification_request_info": info, "signature_algorithm": _algorithm(),
        "signature": primitives.rsa_sign(private_key, info.dump()),
    })
    return _to_pem("CERTIFICATE REQUEST", request.dump())


def parse_csr(csr_pem: str) -> tuple[str, str, bytes, bytes]:
    """Return (subject, public_key, signed bytes, signature)."""
    request = csr.CertificationRequest.load(_from_pem("CERTIFICATE REQUEST", csr_pem), strict=True)
    if request["signature_algorithm"]["algorithm"].native != SIGNATURE_ALGORITHM:
        raise ValueError("unexpected signature algorithm")
    info = request["certification_request_info"]
    return (info["subject"].native["common_name"], _public_key_text(info["subject_pk_info"]),
            info.dump(), request["signature"].native)
