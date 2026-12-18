"""The interface between the chat app and an encryption scheme.

WHERE THINGS LIVE
-----------------
crypto/                  the team's from-scratch AES, SHA-256, HMAC, HKDF, RSA, DH
algorithms/primitives.py the few functions SealedPost needs, each calling crypto/
                         (the crypto team fills these in)
algorithms/sealedpost.py the SealedPost protocol: AES + DH key exchange + RSA
ca/authority.py          the Certificate Authority (issues and checks certificates)
algorithms/plaintext.py  no encryption, for the Wireshark before/after demo

The chat app only talks to schemes through the small interface below. The
server never runs any of it: it only forwards whatever `encrypt` returns.
Everything is plain `str` so it can travel inside JSON.

THE CONTEXT OBJECT (`ctx`)
--------------------------
Every method gets a `CipherContext` for the chat it is used in:

    ctx.me               my username
    ctx.peer             the other user's username
    ctx.sender           when decrypting: who the server says sent the message
    ctx.my_public_key    my RSA public key (or None)
    ctx.my_private_key   my RSA private key (or None) - never leaves this device
    ctx.peer_public_key  the peer's RSA public key, taken from their certificate
                         AFTER the app checked it with the CA (None if it failed)
    ctx.session          a dict saved on this device per (peer, scheme),
                         e.g. the session keys agreed by the key exchange
    ctx.send_handshake(data)   send a key-exchange string to the peer
                               (they receive it in `on_handshake`)
"""

from dataclasses import dataclass, field
from typing import Callable


@dataclass
class CipherContext:
    me: str
    peer: str
    sender: str | None = None
    my_public_key: str | None = None
    my_private_key: str | None = None
    peer_public_key: str | None = None
    session: dict = field(default_factory=dict)
    send_handshake: Callable[[str], None] = lambda data: None


class Algorithm:
    # Shown in the app and sent on the wire with every message. Must be unique.
    name: str = "Unnamed"
    description: str = ""

    # False = shown greyed-out in the app so nobody can select it yet.
    implemented: bool = False

    # True = the app makes an RSA key pair on log-in (generate_keypair), gets it
    # certified by the server's CA, and checks peers' certificates.
    uses_certificate: bool = False

    # True = the app calls start_handshake before the first message in a chat
    # and waits until is_ready() before letting the user send.
    uses_handshake: bool = False

    # ---- keys -------------------------------------------------------------
    def generate_keypair(self) -> tuple[str, str]:
        """Return (public_key, private_key). Only called if uses_certificate is True."""
        raise NotImplementedError

    # ---- key exchange ----------------------------------------------------
    def start_handshake(self, ctx: CipherContext) -> None:
        """Begin a key exchange with ctx.peer, e.g. ctx.send_handshake(my_value)."""

    def on_handshake(self, ctx: CipherContext, data: str) -> None:
        """Handle a key-exchange string received from ctx.peer. Store results in ctx.session."""

    def is_ready(self, ctx: CipherContext) -> bool:
        """Can we encrypt to ctx.peer right now? (e.g. is the session key agreed?)"""
        return True

    # ---- messages --------------------------------------------------------
    def encrypt(self, ctx: CipherContext, plaintext: str) -> str:
        raise NotImplementedError

    def decrypt(self, ctx: CipherContext, ciphertext: str) -> str:
        raise NotImplementedError
