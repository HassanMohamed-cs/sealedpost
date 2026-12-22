"""Glue between the chat app, the encryption schemes and the CA.

The UI never calls a scheme directly: it asks this engine to encrypt,
decrypt, check readiness, or handle a key-exchange message.

Certificates: on log-in the engine makes sure this user's RSA key has a valid
certificate, saved on this device: it sends the CA a signing request (CSR) the
first time, and renews the certificate before it expires. Before a key exchange
it fetches the other user's certificate and checks it against the CA certificate
installed in trust/. Only a key from a certificate that checks out is handed to
the scheme (ctx.peer_public_key).
"""

import copy
import json

import algorithms
from algorithms import Algorithm, CipherContext
from ca import authority, x509

from .api import Api, ApiError
from .store import LocalStore
from .trust import installed_roots


def _err(e: Exception) -> str:
    return str(e) or type(e).__name__


class CertificateError(Exception):
    pass


class CryptoEngine:
    def __init__(self, api: Api, store: LocalStore, me: str) -> None:
        self.api = api
        self.store = store
        self.me = me
        self.roots: list[str] = []                  # CA certificates installed on this device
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
        self.roots = installed_roots()
        if not self.roots:
            raise CertificateError("no CA certificate is installed on this device. Copy the file "
                                   "sealedpost-ca-….pem from the server's trust folder into this app's "
                                   "trust folder (or pull the latest code), then log in again.")
        keys = self.store.keys(alg.name) or self._new_keys(alg)
        cert = self._valid_saved_certificate(alg, keys)
        if cert is None:
            cert = self._request_certificate(alg, keys)
        self.my_certificate = cert

    def _valid_saved_certificate(self, alg: Algorithm, keys: dict) -> dict | None:
        """The certificate saved on this device, if it can still be used."""
        saved = self.store.certificate(alg.name)
        if not saved:
            return None
        try:
            cert = self._check(saved, self.me, keys["public"])
        except CertificateError:
            return None  # expired, or from a CA that is no longer installed here
        if authority.needs_renewal(saved):
            return None
        try:  # was it revoked or replaced meanwhile?
            return cert if self.api.certificate(self.me) == saved else None
        except ApiError as e:
            return None if e.status == 404 else cert  # CA not reachable: the saved one is still valid

    def _request_certificate(self, alg: Algorithm, keys: dict) -> dict:
        """Renew the saved certificate, or enroll if there is none for this key."""
        csr = authority.create_csr(self.me, keys["public"], keys["private"])
        try:
            if self.store.certificate(alg.name):
                try:
                    pem = self.api.renew(csr)
                except ApiError as e:
                    if e.status != 404:
                        raise
                    pem = self.api.enroll(csr)
            else:
                pem = self.api.enroll(csr)
        except ApiError as e:
            if e.status != 409:
                raise
            keys = self._new_keys(alg)  # the old key was revoked: start over with a new one
            pem = self.api.enroll(authority.create_csr(self.me, keys["public"], keys["private"]))
        cert = self._check(pem, self.me, keys["public"])
        self.store.set_certificate(alg.name, pem)
        self.store.save()
        return cert

    def _check(self, pem: str, subject: str, public_key: str | None = None) -> dict:
        """Return the certificate's fields, or raise CertificateError if it can't be trusted."""
        if not any(authority.verify_certificate(pem, root) for root in self.roots):
            raise CertificateError(f"{subject}'s certificate is NOT signed by a CA installed on this device, "
                                   "has expired, or this device's date and time are wrong. "
                                   "Their key is not trusted.")
        cert = x509.parse_certificate(pem)
        if cert["subject"] != subject:
            raise CertificateError(f"the certificate is for {cert['subject']!r}, not {subject!r}")
        if public_key is not None and json.loads(cert["public_key"]) != json.loads(public_key):
            raise CertificateError("the certificate does not match my key")
        return cert

    # ---- other users' certificates ----------------------------------------------
    def peer_certificate(self, peer: str) -> dict:
        """The peer's verified certificate (fetched once per run, re-checked on demand)."""
        if peer in self._peer_certs:
            return self._peer_certs[peer]
        if self.identity_problem:
            raise CertificateError(self.identity_problem)
        try:
            pem = self.api.certificate(peer)
        except ApiError as e:
            raise CertificateError(_err(e)) from None
        cert = self._check(pem, peer)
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

    def check_accounts(self, users: list[dict]) -> None:
        """A deleted and recreated user has new keys: don't use the old account's session."""
        changed = [u["username"] for u in users if u.get("account")
                   and self.store.peer_account_changed(u["username"], u["account"])]
        for peer in changed:
            self.forget_peer(peer)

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
            self.api.send_handshake(peer, alg.name, str(data))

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
            if start:  # the user is sending: maybe the CA is available by now
                self.setup_identity()
            if self.identity_problem:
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
        try:
            cached = self.store.plaintext(msg["id"])
        except Exception:
            cached = None  # the saved copy was damaged: decrypt the message again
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
        before = copy.deepcopy(ctx.session)
        if alg.uses_certificate and not ctx.peer_public_key:
            return (f"Refused a key exchange from {peer}: "
                    f"{self._peer_problems.get(peer, self.identity_problem or 'no certificate')}")
        try:
            alg.on_handshake(ctx, hs["data"])
        except Exception as e:
            ctx.session.clear()
            ctx.session.update(before)  # keep the previous session if this exchange failed
            return f"Key exchange with {peer} failed: {_err(e)}"
        finally:
            self.store.save()
        return None
