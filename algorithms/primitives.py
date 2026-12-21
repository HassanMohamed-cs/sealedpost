"""The crypto building blocks SealedPost needs, connected to the team's crypto/ code.

Each function here only CALLS the team's code in the crypto/ package; the
team's files are used exactly as they wrote them. This file just converts
formats between their functions and the app.

Status:
* AES, HMAC, HKDF          -> wired to crypto/aes/ and crypto/sha256.py (done)
* RSA keys, sign, verify   -> wired to crypto/rsa_dh/rsa.py (done)
* DH                       -> wired to crypto/rsa_dh/dh.py (done)

RSA only signs (the DH values and the CA's certificates); nothing is
RSA-encrypted, so no RSA encrypt/decrypt is needed.

The protocol that strings these together (who sends what, key derivation,
encrypt-then-MAC, message format) is already written in sealedpost.py.
The CA (ca/authority.py) also uses the RSA functions below.

Every function is wired, so READY = True.

Formats
-------
* RSA keys travel as text (inside JSON and certificates), so they are `str`.
  Pick any format you like ("n,e" in hex, base64, ...) as long as your own
  functions can read it back.
* Everything else is `bytes`, or `int` for Diffie-Hellman values.
"""

import json

# True: every function below works, so the admin can turn encryption on.
READY = True

# AES key length in bytes. The team's AES is AES-256 (crypto/aes/constants.py: KEY_SIZE = 32).
AES_KEY_BYTES = 32

# The crypto/ imports happen inside the functions, so the app still starts
# (in Plaintext) on a copy that doesn't have the crypto/ folder yet.


# ---------------------------------------------------------------- RSA
# Used for: each user's identity key (certified by the CA), and signing the
# Diffie-Hellman values so the receiver knows who sent them.

# The team's RSA (crypto/rsa_dh/rsa.py) uses key objects; the app and the CA
# need keys as text, so they are stored as JSON of the key's numbers.
_PRIVATE_FIELDS = ("n", "e", "d", "p", "q", "dp", "dq", "qinv")


def rsa_generate_keypair() -> tuple[str, str]:
    """Return (public_key, private_key) as JSON text."""
    from crypto.rsa_dh.rsa import rsa_keygen
    key = rsa_keygen()
    public = json.dumps({"n": key.n, "e": key.e})
    private = json.dumps({f: getattr(key, f) for f in _PRIVATE_FIELDS})
    return public, private


def rsa_sign(private_key: str, data: bytes) -> bytes:
    """Sign SHA-256(data) with the private key."""
    from crypto.rsa_dh.rsa import RSAPrivateKey, rsa_sign as team_sign
    return team_sign(RSAPrivateKey(**json.loads(private_key)), data)


def rsa_verify(public_key: str, data: bytes, signature: bytes) -> bool:
    """True if `signature` is a valid rsa_sign of `data` for this public key."""
    from crypto.rsa_dh.rsa import RSAPublicKey, rsa_verify as team_verify
    try:
        return team_verify(RSAPublicKey(**json.loads(public_key)), data, signature)
    except (ValueError, TypeError):
        return False  # malformed key text: not a valid signature


# ---------------------------------------------------------------- Diffie-Hellman
# Agrees the shared secret the AES key is made from. Use a fixed, well-known
# prime p and generator g (e.g. the RFC 3526 2048-bit group).

def dh_generate() -> tuple[int, int]:
    """Return (private_value, public_value): a random a, and A = g^a mod p."""
    from crypto.rsa_dh.dh import dh_generate_keypair
    return dh_generate_keypair()


def dh_shared_secret(private_value: int, peer_public_value: int) -> bytes:
    """Return (peer_public_value ^ private_value mod p) as bytes.

    Raises ValueError if the peer's value is invalid (out of range or not in
    the DH subgroup), so the key exchange is aborted instead of using a weak key.
    """
    from crypto.rsa_dh.dh import dh_compute_shared, int_to_fixed_bytes
    return int_to_fixed_bytes(dh_compute_shared(private_value, peer_public_value))


def dh_public_bytes(public_value: int) -> bytes:
    """A DH public value as fixed-length big-endian bytes (length of p)."""
    from crypto.rsa_dh.dh import int_to_fixed_bytes
    return int_to_fixed_bytes(public_value)


# ---------------------------------------------------------------- AES
# The team's AES-256 in CTR mode (crypto/aes/mop_ctr.py). crypt_ctr makes a
# fresh random 12-byte nonce itself and returns a list of (nonce, ciphertext)
# pieces (one piece for any normal-sized message). We send it as
# nonce + ciphertext, and rebuild the list to decrypt.

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Return nonce + ciphertext. `key` is AES_KEY_BYTES long."""
    from crypto.aes.keyExpansion import key_expansion
    from crypto.aes.mop_ctr import NONCE_SIZE, crypt_ctr, generate_nonce

    if not plaintext:  # crypt_ctr returns no pieces for empty input
        return generate_nonce()
    pieces = crypt_ctr(plaintext, key_expansion(key))
    if len(pieces) != 1:
        raise ValueError("message too long for one AES-CTR nonce")
    nonce, ciphertext = pieces[0]
    assert len(nonce) == NONCE_SIZE
    return nonce + ciphertext


def aes_decrypt(key: bytes, data: bytes) -> bytes:
    """Reverse of aes_encrypt."""
    from crypto.aes.keyExpansion import key_expansion
    from crypto.aes.mop_ctr import NONCE_SIZE, crypt_ctr

    if len(data) < NONCE_SIZE:
        raise ValueError("ciphertext too short")
    nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
    if not ciphertext:
        return b""
    return crypt_ctr([(nonce, ciphertext)], key_expansion(key))


# ---------------------------------------------------------------- SHA-256 based
# The team's crypto/sha256.py.

def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256 tag (32 bytes). Protects messages from being tampered with."""
    from crypto.sha256 import hmac
    return hmac(key, data)


def hkdf(secret: bytes, length: int, info: bytes) -> bytes:
    """HKDF-SHA256: turn the DH shared secret into `length` bytes of key material."""
    from crypto.sha256 import hkdf as team_hkdf
    return team_hkdf(secret, length=length, info=info)
