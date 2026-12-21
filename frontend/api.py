"""Plain-HTTP calls to the server (visible in Wireshark)."""

import requests

from algorithms.version import APP_VERSION


class ApiError(Exception):
    pass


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
        self.session = requests.Session()

    @property
    def ws_url(self) -> str:
        return self.base_url.replace("http", "ws", 1) + f"/ws?token={self.token}"

    def _request(self, method: str, path: str, **kwargs):
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            r = self.session.request(method, self.base_url + path, headers=headers, timeout=6, **kwargs)
        except requests.RequestException:
            raise ApiError(f"Cannot reach the server at {self.base_url}. Check that it is running and "
                           "that this device is on the same network, or click Find.") from None
        if not r.ok:
            try:
                detail = r.json().get("detail")
                if isinstance(detail, list):  # validation errors
                    detail = "; ".join(f"{d['loc'][-1]}: {d['msg']}" for d in detail)
            except ValueError:
                detail = r.text
            raise ApiError(detail or f"HTTP {r.status_code}")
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

    # certificate authority ---------------------------------------------------
    def ca_certificate(self) -> dict:
        return self._request("GET", "/ca/certificate")["certificate"]

    def request_certificate(self, public_key: str) -> dict:
        return self._request("POST", "/ca/sign", json={"public_key": public_key})["certificate"]

    def certificate(self, username: str) -> dict:
        return self._request("GET", f"/certs/{username}")["certificate"]
