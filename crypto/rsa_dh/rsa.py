# ASN.1 DER prefix for SHA-256 DigestInfo RFC 8017
from dataclasses import dataclass


SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)

@dataclass
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int 
    