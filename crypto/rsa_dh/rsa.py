# ASN.1 DER prefix for SHA-256 DigestInfo RFC 8017
from dataclasses import dataclass
import math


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

    @property
    def public_key(self) -> "RSAPublicKey":
        return RSAPublicKey(self.n, self.e)

@dataclass
class RSAPublicKey:
    n: int
    e: int

    @property
    def key_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

def rsa_keygen(bits: int = 2048, e: int = 65537) -> RSAPrivateKey:
    """
    Generate an RSA key pair with the specified bit length and public exponent.

    Args:
        bits (int): The bit length of the RSA modulus (default: 2048).
        e (int): The public exponent (default: 65537).

    Returns:
        RSAPrivateKey: The generated RSA private key.
    """
    from crypto.rsa_dh.primes import generate_prime
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p-1)*(q-1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            return RSAPrivateKey(
                n = n,
                e = e,
                d = d,
                p = p,
                q = q,
                dp = d % (p-1),
                dq = d % (q-1),
                qinv = pow(q, -1, p)
            )
def _emsa_pkcs1_v15_sha256_encode(message: bytes, em_len: int) -> bytes:
    """
    Encode the message using EMSA-PKCS1-v1_5 encoding for SHA-256.

    Args:
        message (bytes): The message to encode.
        em_len (int): The intended length of the encoded message.

    Returns:
        bytes: The encoded message.
    """
    from crypto.sha256 import sha256
    digest = sha256(message)
    t = SHA256_DIGEST_INFO_PREFIX + digest
    t_len = len(t)
    if em_len < t_len + 11:
        raise ValueError("Intended encoded message length too short.")
    ps = b'\xFF' * (em_len - t_len - 3)
    return b'\x00\x01' + ps + b'\x00' + t

def rsa_sign(priv: RSAPrivateKey, message: bytes) -> bytes:
    """
    Sign a message using RSA with PKCS#1 v1.5 padding and SHA-256 hashing.

    Args:
        priv (RSAPrivateKey): The RSA private key.
        message (bytes): The message to sign.

    Returns:
        bytes: The RSA signature.
    """
    k = (priv.n.bit_length() + 7) // 8
    em = _emsa_pkcs1_v15_sha256_encode(message, k)
    m = int.from_bytes(em, 'big')
    m1 = pow(m % priv.p, priv.dp, priv.p)
    m2 = pow(m % priv.q, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    s = (m2 + h * priv.q) % priv.n
    return s.to_bytes(k, 'big')

def rsa_verify(pub: RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """
    Verify an RSA signature using PKCS#1 v1.5 padding and SHA-256 hashing.

    Args:
        pub (RSAPublicKey): The RSA public key.
        message (bytes): The original message.
        signature (bytes): The RSA signature to verify.

    Returns:
        bool: True if the signature is valid, False otherwise.
    """
    k = pub.key_bytes
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, 'big')
    if s >= pub.n:
        return False
    m = pow(s, pub.e, pub.n)
    em = m.to_bytes(k, 'big')
    try:
        em2 = _emsa_pkcs1_v15_sha256_encode(message, k)
    except ValueError:
        return False
    return em == em2