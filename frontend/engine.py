"""Glue between the chat app, the encryption schemes and the CA.

The UI never calls a scheme directly: it asks this engine to encrypt,
decrypt, check readiness, or handle a key-exchange message.

Certificates: on log-in the engine gets this user's RSA key certified by the
server's CA. Before a key exchange it fetches the other user's certificate and
checks it with ca/authority.py; only a key from a certificate that checks out
is handed to the scheme (ctx.peer_public_key).
"""

from typing import Callable

import algorithms
from algorithms import Algorithm, CipherContext
from ca import authority

from .api import Api, ApiError
from .store import LocalStore


def _err(e: Exception) -> str:
    return str(e) or type(e).__name__


class CertificateError(Exception):
    pass


class CryptoEngine:
    def __init__(self, api: Api, store: LocalStore, me: str, send_ws: Callable[[dict], bool]) -> None:
        self.api = api
        self.store = store
        self.me = me
        self.send_ws = send_ws
        self.ca_certificate: dict | None = None
        self.my_certificate: dict | None = None
        self.identity_problem: str | None = None    # why I have no certificate, if so
        self._peer_certs: dict[str, dict] = {}      # verified certificates, per user
        self._peer_problems: dict[str, str] = {}    # why a peer's certificate was refused

    # ---- my identity ------------------------------------------------------------
    def setup_identity(self) -> None:
        """Make sure I have an RSA key pair with a valid certificate from the CA."""
        self.identity_problem = None
        for alg in algorithms.ALGORITHMS:
            if alg.implemented and alg.uses_certificate:
                try:
                    self._certify(alg)
                except Exception as e:
                    self.identity_problem = f"Encryption unavailable: {_err(e)}"

    def _new_keys(self, alg: Algorithm) -> dict:
        public, private = alg.generate_keypair()
        self.store.set_keys(alg.name, public, private)
        self.store.save()
        return self.store.keys(alg.name)

    def _certify(self, alg: Algorithm) -> None:
        self.ca_certificate = self.api.ca_certificate()
        keys = self.store.keys(alg.name) or self._new_keys(alg)
        try:
            cert = self.api.request_certificate(keys["public"])
        except ApiError as e:
            if "revoked" not in str(e):
                raise
            keys = self._new_keys(alg)  # the old key was revoked: start over with a new one
            cert = self.api.request_certificate(keys["public"])
        self._check(cert, self.me, keys["public"])
        self.my_certificate = cert

    def _check(self, cert: dict, subject: str, public_key: str | None = None) -> None:
        """Raise CertificateError unless `cert` is a valid CA certificate for `subject`."""
        if self.ca_certificate is None:
            raise CertificateError("the CA's certificate is not available")
        try:
            ok = authority.verify_certificate(cert, self.ca_certificate)
        except Exception as e:
            raise CertificateError(f"could not check the certificate: {_err(e)}") from None
        if not ok:
            raise CertificateError(f"{subject}'s certificate is NOT signed by the CA, has expired, or this "
                                   "device's date and time are wrong. Their key is not trusted.")
        if cert.get("subject") != subject:
            raise CertificateError(f"the certificate is for {cert.get('subject')!r}, not {subject!r}")
        if public_key is not None and cert.get("public_key") != public_key:
            raise CertificateError("the certificate does not match my key")

    # ---- other users' certificates ----------------------------------------------
    def peer_certificate(self, peer: str) -> dict:
        """The peer's verified certificate (fetched once per run, re-checked on demand)."""
        if peer in self._peer_certs:
            return self._peer_certs[peer]
        if self.identity_problem:
            raise CertificateError(self.identity_problem)
        try:
            cert = self.api.certificate(peer)
        except ApiError as e:
            raise CertificateError(_err(e)) from None
        self._check(cert, peer)
        self._peer_certs[peer] = cert
        self._peer_problems.pop(peer, None)
        return cert

    def forget_peer(self, peer: str) -> None:
        """Their certificate changed or was revoked: re-check it and agree a new key."""
        self._peer_certs.pop(peer, None)
        for alg in algorithms.ALGORITHMS:
            if alg.uses_handshake:
                self.store.restart_session(peer, alg.name)
        self.store.save()

    # ---- context ------------------------------------------------------------
    def context(self, peer: str, alg: Algorithm, sender: str | None = None,
                with_peer_key: bool = False) -> CipherContext:
        keys = self.store.keys(alg.name) or {}
        peer_key = None
        if alg.uses_certificate and with_peer_key:
            try:
                peer_key = self.peer_certificate(peer)["public_key"]
            except CertificateError as e:
                self._peer_problems[peer] = _err(e)

        def send_handshake(data: str) -> None:
            self.send_ws({"type": "handshake", "to": peer, "algorithm": alg.name, "data": str(data)})

        return CipherContext(
            me=self.me,
            peer=peer,
            sender=sender,
            my_public_key=keys.get("public"),
            my_private_key=keys.get("private"),
            peer_public_key=peer_key,
            session=self.store.session(peer, alg.name),
            send_handshake=send_handshake,
        )

    def readiness(self, peer: str, name: str, start: bool = True) -> str | None:
        """None if we can send to `peer` with `name` now, otherwise the reason why not."""
        alg = algorithms.get(name)
        if alg is None:
            return f"Unknown scheme '{name}'"
        if not alg.implemented:
            return f"{name} is not ready yet (the crypto functions are not filled in)"
        if alg.uses_certificate and self.identity_problem:
            return self.identity_problem
        if not alg.uses_handshake:
            return None
        try:
            if alg.is_ready(self.context(peer, alg)):
                return None
        except Exception as e:
            return f"{name} error: {_err(e)}"

        if not self.store.handshake_started(peer, name):
            if not start:
                return None  # the key exchange starts with the first message
            ctx = self.context(peer, alg, with_peer_key=True)
            if alg.uses_certificate and not ctx.peer_public_key:
                return f"Can't start a secure chat with {peer}: {self._peer_problems.get(peer, 'no certificate')}"
            self.store.mark_handshake_started(peer, name)
            try:
                alg.start_handshake(ctx)
            except Exception as e:
                self.store.mark_handshake_started(peer, name, False)
                self.store.save()
                return f"Key exchange failed: {_err(e)}"
            self.store.save()
        return f"Setting up a secure session with {peer}. Waiting for their reply…"

    def restart_key_exchange(self, peer: str, name: str) -> None:
        self._peer_certs.pop(peer, None)
        self.store.restart_session(peer, name)
        self.store.save()

    # ---- messages -------------------------------------------------------------
    def encrypt(self, peer: str, name: str, plaintext: str) -> str:
        alg = algorithms.get(name)
        payload = alg.encrypt(self.context(peer, alg, sender=self.me), plaintext)
        self.store.save()  # the scheme may have updated its session
        return payload

    def decrypt(self, msg: dict, save: bool = True) -> tuple[str, bool]:
        """Return (text, ok). ok=False means `text` is an error description."""
        cached = self.store.plaintext(msg["id"])
        if cached is not None:
            return cached, True
        alg = algorithms.get(msg["algorithm"])
        if alg is None:
            return f"Unknown scheme '{msg['algorithm']}'", False
        mine = msg["sender"] == self.me
        peer = msg["recipient"] if mine else msg["sender"]
        try:
            text = alg.decrypt(self.context(peer, alg, sender=msg["sender"]), msg["payload"])
        except Exception as e:
            if mine:
                return "Sent from another device: the original text is not stored here", False
            return f"Could not decrypt ({alg.name}): {_err(e)}", False
        self.store.set_plaintext(msg["id"], text)
        if save:
            self.store.save()
        return text, True

    def remember_sent(self, msg_id: int, plaintext: str) -> None:
        self.store.set_plaintext(msg_id, plaintext)
        self.store.save()

    # ---- key exchange ---------------------------------------------------------
    def on_handshake(self, hs: dict) -> str | None:
        """Handle a received handshake. Returns an error message, if any."""
        alg = algorithms.get(hs["algorithm"])
        if alg is None or not alg.implemented:
            return f"Received a {hs['algorithm']} key exchange, but it is not available here"
        peer = hs["sender"]
        self._peer_certs.pop(peer, None)  # always re-check the sender's certificate
        ctx = self.context(peer, alg, with_peer_key=True)
        if alg.uses_certificate and not ctx.peer_public_key:
            return (f"Refused a key exchange from {peer}: "
                    f"{self._peer_problems.get(peer, self.identity_problem or 'no certificate')}")
        try:
            alg.on_handshake(ctx, hs["data"])
        except Exception as e:
            return f"Key exchange with {peer} failed: {_err(e)}"
        finally:
            self.store.save()
        return None
