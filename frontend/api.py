"""Plain-HTTP calls to the chat server and to the CA (visible in Wireshark)."""

from urllib.parse import urlparse

import requests

from algorithms.version import APP_VERSION


class ApiError(Exception):
    def __init__(self, detail: str, status: int | None = None) -> None:
        super().__init__(detail)
        self.status = status  # HTTP status code, None if there was no answer


def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


class Api:
    def __init__(self, base_url: str) -> None:
        self.base_url = normalize_url(base_url)
        self.token: str | None = None
        self.encryption = False  # the admin's switch, as reported at log-in
        self.server_id: str | None = None  # permanent ID of the server (its IP can change)
        self._ca_port = 8001
        self._ca_url: str | None = None    # only if the CA is on another computer
        self.session = requests.Session()

    @property
    def ws_url(self) -> str:
        return self.base_url.replace("http", "ws", 1) + f"/ws?token={self.token}"

    @property
    def ca_url(self) -> str:
        """The CA normally runs next to the chat server, so it moves with it."""
        return self._ca_url or f"http://{urlparse(self.base_url).hostname}:{self._ca_port}"

    def _request(self, method: str, path: str, ca: bool = False, session=None, **kwargs):
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            r = (session or self.session).request(method, (self.ca_url if ca else self.base_url) + path,
                                                  headers=headers, timeout=6, **kwargs)
        except requests.RequestException:
            if ca:
                raise ApiError(f"Cannot reach the Certificate Authority at {self.ca_url}. "
                               "Check that it is running (start-ca) on the server computer.") from None
            raise ApiError(f"Cannot reach the server at {self.base_url}. Check that it is running and "
                           "that this device is on the same network, or click Find.") from None
        if not r.ok:
            try:
                detail = r.json().get("detail")
                if isinstance(detail, list):  # validation errors
                    detail = "; ".join(f"{d['loc'][-1]}: {d['msg']}" for d in detail)
            except ValueError:
                detail = r.text
            raise ApiError(detail or f"HTTP {r.status_code}", r.status_code)
        return r.json()

    # accounts -------------------------------------------------------------
    def register(self, username: str, display_name: str, password: str) -> None:
        self._request("POST", "/register",
                      json={"username": username, "display_name": display_name, "password": password,
                            "app_version": APP_VERSION})

    def login(self, username: str, password: str) -> dict:
        data = self._request("POST", "/login", json={"username": username, "password": password,
                                                     "app_version": APP_VERSION})
        self.token = data["token"]
        self.encryption = bool(data.get("encryption", False))
        self.server_id = data.get("server_id")
        self._ca_port = data.get("ca_port") or 8001
        self._ca_url = data.get("ca_url")
        return data["user"]

    def move_to(self, url: str) -> None:
        """The same server is now at a different address (its IP changed)."""
        self.base_url = normalize_url(url)

    def logout(self) -> None:
        try:
            self._request("POST", "/logout")
        except ApiError:
            pass
        self.token = None

    # data -------------------------------------------------------------------
    def users(self) -> list[dict]:
        return self._request("GET", "/users")

    def conversations(self) -> list[dict]:
        return self._request("GET", "/conversations")

    def messages(self, peer: str) -> list[dict]:
        return self._request("GET", f"/messages/{peer}")

    def send_message(self, to: str, algorithm: str, payload: str, client_id: str, session=None) -> dict:
        return self._request("POST", "/messages", session=session,
                             json={"to": to, "algorithm": algorithm, "payload": payload,
                                   "client_id": client_id})["message"]

    def receive_message(self, msg_id: int) -> dict:
        return self._request("GET", f"/message/{msg_id}")["message"]

    def receive_handshake(self, hs_id: int) -> dict:
        return self._request("GET", f"/handshakes/{hs_id}")["handshake"]

    def send_handshake(self, to: str, algorithm: str, data: str) -> None:
        self._request("POST", "/handshakes", json={"to": to, "algorithm": algorithm, "data": data})

    # certificate authority (a separate program) --------------------------------
    # There is deliberately no call to download the CA's own certificate: see trust.py.
    def enroll(self, csr: str) -> str:
        return self._request("POST", "/enroll", ca=True, json={"csr": csr})["certificate"]

    def renew(self, csr: str) -> str:
        return self._request("POST", "/renew", ca=True, json={"csr": csr})["certificate"]

    def certificate(self, username: str) -> str:
        return self._request("GET", f"/certificates/{username}", ca=True)["certificate"]
