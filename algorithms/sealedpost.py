"""The SealedPost scheme: AES for messages, Diffie-Hellman for the key,
RSA signatures to authenticate the key exchange, and a CA so RSA keys can be trusted.

Already written: only the building blocks in primitives.py (crypto team)
and the CA in ca/authority.py are left to fill in.

1. IDENTITY (on log-in, done by the app)
   Each user has an RSA key pair. The CA on the server certifies the public
   key: "this key belongs to alice". Before using anyone's key, the app checks
   their certificate (ctx.peer_public_key is only set if it checks out).

2. KEY EXCHANGE (first message in a chat, or "Restart key exchange")
   Alice                                             Bob
   a, A = dh_generate()
   init: A, signed with Alice's RSA key ─────────▶  check Alice's certificate
                                                     check the signature on A
                                                     b, B = dh_generate()
                                     ◀───────────── reply: B, signed with Bob's key
                                                     (the signature covers A and B)
   check Bob's certificate,
   check the signature on A and B
   Both: secret = DH shared secret
         HKDF(secret) -> AES key + HMAC key   (one pair per session id "sid")

   A and B are public values, so they are sent as they are: seeing them does not
   reveal the secret (discrete logarithm problem). The RSA signatures prove who
   sent them, so nobody in the middle can swap in their own DH value.

3. MESSAGES
   payload = {"v":1, "sid":..., "from":..., "ct": AES(key, text), "tag": HMAC(...)}
   encrypt-then-MAC: the receiver checks the HMAC tag before decrypting.
"""

import base64
import hmac as _hmac  # only for compare_digest (constant-time comparison)
import json
import secrets

from . import primitives as P
from .base import Algorithm, CipherContext

VERSION = 2  # 2: DH values are signed, no longer RSA-encrypted
MAC_KEY_BYTES = 32


class HandshakeError(Exception):
    pass


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode(), validate=True)


def _transcript(kind: str, sid: str, initiator: str, responder: str, *values: bytes) -> bytes:
    """Exactly what gets signed: binds the DH values to this session and these two users."""
    head = f"SealedPost/{kind}|{sid}|{initiator}|{responder}".encode()
    return b"|".join([head, *values])


def _derive_keys(secret: bytes, sid: str, initiator: str, responder: str) -> dict:
    info = f"SealedPost v{VERSION}|{sid}|{initiator}|{responder}".encode()
    material = P.hkdf(secret, P.AES_KEY_BYTES + MAC_KEY_BYTES, info)
    return {"enc": material[:P.AES_KEY_BYTES].hex(), "mac": material[P.AES_KEY_BYTES:].hex()}


def _mac_input(sender: str, sid: str, ct: bytes) -> bytes:
    return f"{sender}|{sid}|".encode() + ct


class SealedPost(Algorithm):
    name = "SealedPost"
    description = "AES messages, Diffie-Hellman key exchange signed with RSA, CA-certified keys"
    uses_certificate = True
    uses_handshake = True

    @property
    def implemented(self) -> bool:  # follows the crypto team's switch
        return P.READY

    # ---- identity key -------------------------------------------------------
    def generate_keypair(self) -> tuple[str, str]:
        return P.rsa_generate_keypair()

    # ---- session state (ctx.session, saved on this device only) -------------
    # {"current": sid, "keys": {sid: {"enc": hex, "mac": hex}},
    #  "pending": {sid: {"a": hex, "A": b64}}}
    @staticmethod
    def _state(ctx: CipherContext) -> dict:
        ctx.session.setdefault("keys", {})
        ctx.session.setdefault("pending", {})
        return ctx.session

    def _need_peer_key(self, ctx: CipherContext) -> str:
        if not ctx.peer_public_key:
            raise HandshakeError(f"no verified certificate for {ctx.peer}")
        return ctx.peer_public_key

    # ---- key exchange --------------------------------------------------------
    def start_handshake(self, ctx: CipherContext) -> None:
        state = self._state(ctx)
        self._need_peer_key(ctx)  # their certificate is needed to check the reply
        sid = secrets.token_hex(8)
        a, A = P.dh_generate()
        A_bytes = P.dh_public_bytes(A)
        signature = P.rsa_sign(ctx.my_private_key, _transcript("init", sid, ctx.me, ctx.peer, A_bytes))
        state["pending"][sid] = {"a": format(a, "x"), "A": b64(A_bytes)}
        ctx.send_handshake(json.dumps({
            "v": VERSION, "type": "init", "sid": sid,
            "A": b64(A_bytes),
            "sig": b64(signature),
        }))

    def on_handshake(self, ctx: CipherContext, data: str) -> None:
        msg = json.loads(data)
        if msg.get("v") != VERSION:
            raise HandshakeError("unsupported key-exchange version")
        if msg["type"] == "init":
            self._on_init(ctx, msg)
        elif msg["type"] == "reply":
            self._on_reply(ctx, msg)
        else:
            raise HandshakeError(f"unknown key-exchange step {msg['type']!r}")

    def _on_init(self, ctx: CipherContext, msg: dict) -> None:
        # We are the responder; ctx.peer started the exchange.
        state = self._state(ctx)
        peer_key = self._need_peer_key(ctx)
        sid = msg["sid"]
        A_bytes = unb64(msg["A"])
        if not P.rsa_verify(peer_key, _transcript("init", sid, ctx.peer, ctx.me, A_bytes), unb64(msg["sig"])):
            raise HandshakeError(f"the signature on {ctx.peer}'s key exchange is not valid")

        b, B = P.dh_generate()
        B_bytes = P.dh_public_bytes(B)
        secret = P.dh_shared_secret(b, int.from_bytes(A_bytes, "big"))
        state["keys"][sid] = _derive_keys(secret, sid, ctx.peer, ctx.me)
        state["current"] = sid
        signature = P.rsa_sign(ctx.my_private_key,
                               _transcript("reply", sid, ctx.peer, ctx.me, A_bytes, B_bytes))
        ctx.send_handshake(json.dumps({
            "v": VERSION, "type": "reply", "sid": sid,
            "B": b64(B_bytes),
            "sig": b64(signature),
        }))

    def _on_reply(self, ctx: CipherContext, msg: dict) -> None:
        # We are the initiator; ctx.peer answered our init.
        state = self._state(ctx)
        peer_key = self._need_peer_key(ctx)
        sid = msg["sid"]
        pending = state["pending"].get(sid)
        if pending is None:
            raise HandshakeError("reply to a key exchange this device did not start")
        A_bytes = unb64(pending["A"])
        B_bytes = unb64(msg["B"])
        if not P.rsa_verify(peer_key, _transcript("reply", sid, ctx.me, ctx.peer, A_bytes, B_bytes),
                            unb64(msg["sig"])):
            raise HandshakeError(f"the signature on {ctx.peer}'s key exchange reply is not valid")
        secret = P.dh_shared_secret(int(pending["a"], 16), int.from_bytes(B_bytes, "big"))
        state["keys"][sid] = _derive_keys(secret, sid, ctx.me, ctx.peer)
        state["current"] = sid
        del state["pending"][sid]

    def is_ready(self, ctx: CipherContext) -> bool:
        state = self._state(ctx)
        return state.get("current") in state["keys"]

    # ---- messages --------------------------------------------------------------
    def encrypt(self, ctx: CipherContext, plaintext: str) -> str:
        state = self._state(ctx)
        sid = state["current"]
        keys = state["keys"][sid]
        ct = P.aes_encrypt(bytes.fromhex(keys["enc"]), plaintext.encode("utf-8"))
        tag = P.hmac_sha256(bytes.fromhex(keys["mac"]), _mac_input(ctx.me, sid, ct))
        return json.dumps({"v": VERSION, "sid": sid, "from": ctx.me, "ct": b64(ct), "tag": b64(tag)},
                          separators=(",", ":"))

    def decrypt(self, ctx: CipherContext, ciphertext: str) -> str:
        msg = json.loads(ciphertext)
        keys = self._state(ctx)["keys"].get(msg.get("sid"))
        if keys is None:
            raise HandshakeError("no key for this message on this device (key exchange missing)")
        if ctx.sender and msg.get("from") != ctx.sender:
            raise HandshakeError("message claims a different sender")
        ct = unb64(msg["ct"])
        tag = P.hmac_sha256(bytes.fromhex(keys["mac"]), _mac_input(msg["from"], msg["sid"], ct))
        if not _hmac.compare_digest(tag, unb64(msg["tag"])):
            raise HandshakeError("integrity check failed: the message was changed")
        return P.aes_decrypt(bytes.fromhex(keys["enc"]), ct).decode("utf-8")
