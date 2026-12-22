"""Chat relay server.

REST (plain HTTP) for accounts, users and history, and for every message and
key-exchange handshake: sent with POST /messages and POST /handshakes, received
with GET /message/{id} and GET /handshakes/{id}.
WebSocket (plain ws://) only for signals to the apps: "message 12 is waiting",
typing, read receipts and presence. No message content travels over it.

Certificates are not handled here: the Certificate Authority is a separate
program (ca/, port 8001) with its own database.

Nothing here uses TLS on purpose: all traffic is visible in Wireshark.
"""

import asyncio
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

import algorithms
from algorithms.version import APP_VERSION

from . import ca_service, db
from .ca_service import CAError

app = FastAPI(title="SealedPost Server")
ADMIN_PAGE = Path(__file__).resolve().parent / "admin" / "index.html"

# WebSocket close code telling the app "your session is no longer valid".
CLOSE_SESSION_ENDED = 4401


# ---------------------------------------------------------------- auth helpers

def current_user(authorization: str = Header(default="")) -> str:
    token = authorization.removeprefix("Bearer ").strip()
    username = db.user_for_token(token) if token else None
    if not username:
        raise HTTPException(status_code=401, detail="Not logged in")
    return username


class RegisterBody(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    display_name: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=4, max_length=128)
    app_version: int | None = None   # older apps don't send it


class LoginBody(BaseModel):
    username: str
    password: str
    app_version: int | None = None
    client: str | None = None        # "admin-panel" for the web page


def check_app_version(version: int | None) -> None:
    """Refuse apps that run a different version of SealedPost than this server."""
    if version == APP_VERSION:
        return
    if version is not None and version > APP_VERSION:
        detail = ("The server is running an older version of SealedPost than this app. "
                  "Update the server's copy (Fetch origin, then Pull origin) and restart the server.")
    else:
        detail = ("This copy of SealedPost is out of date. Update it (Fetch origin, then Pull origin "
                  "in GitHub Desktop, or git pull), then restart the app.")
    raise HTTPException(status_code=426, detail=detail)


class MessageBody(BaseModel):
    to: str = Field(min_length=1, max_length=32)
    algorithm: str = Field(min_length=1, max_length=32)
    payload: str = Field(max_length=1_000_000)
    client_id: str | None = Field(default=None, max_length=64)


class HandshakeBody(BaseModel):
    to: str = Field(min_length=1, max_length=32)
    algorithm: str = Field(min_length=1, max_length=32)
    data: str = Field(min_length=1, max_length=20000)


class EncryptionBody(BaseModel):
    enabled: bool


# The scheme every message must use while the admin has encryption turned on.
ENCRYPTED_SCHEME = "SealedPost"


def encryption_blocker() -> str | None:
    """Why encryption can't be turned on right now, or None if it can."""
    scheme = algorithms.get(ENCRYPTED_SCHEME)
    if scheme is None or not scheme.implemented:
        return "The crypto functions are not finished yet (algorithms/primitives.py: READY = False)"
    ca = ca_service.status()
    if not ca["ready"]:
        return ca["error"] or "The Certificate Authority is not running"
    return None


def encryption_state() -> dict:
    return {"type": "encryption", "enabled": db.encryption_enabled(), "scheme": ENCRYPTED_SCHEME}


class PasswordBody(BaseModel):
    password: str = Field(min_length=4, max_length=128)


def current_admin(me: str = Depends(current_user)) -> str:
    if not db.is_admin(me):
        raise HTTPException(status_code=403, detail="Admins only")
    return me


# ---------------------------------------------------------------- live connections

class ConnectionManager:
    def __init__(self) -> None:
        self.sockets: dict[str, set[WebSocket]] = {}
        self._tasks: set[asyncio.Task] = set()

    def is_online(self, username: str) -> bool:
        return bool(self.sockets.get(username))

    def add(self, username: str, ws: WebSocket) -> bool:
        """Register a socket; return True if the user just came online."""
        first = not self.is_online(username)
        self.sockets.setdefault(username, set()).add(ws)
        return first

    def remove(self, username: str, ws: WebSocket) -> bool:
        """Unregister a socket; return True if the user just went offline."""
        conns = self.sockets.get(username, set())
        conns.discard(ws)
        if not conns:
            self.sockets.pop(username, None)
            return True
        return False

    async def send(self, username: str, data: dict) -> bool:
        delivered = False
        for ws in list(self.sockets.get(username, ())):
            try:
                await ws.send_json(data)
                delivered = True
            except Exception:
                pass
        return delivered

    async def broadcast(self, data: dict, exclude: str | None = None) -> None:
        for username in list(self.sockets):
            if username != exclude:
                await self.send(username, data)

    def kick(self, username: str) -> None:
        """Disconnect every device of `username`; their app returns to the login screen.

        Runs in the background so the admin's request never waits on a slow or
        unresponsive client to finish the WebSocket close handshake.
        """
        async def close_all() -> None:
            for ws in list(self.sockets.get(username, ())):
                try:
                    await ws.close(code=CLOSE_SESSION_ENDED)
                except Exception:
                    pass

        task = asyncio.create_task(close_all())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


manager = ConnectionManager()


# ---------------------------------------------------------------- REST endpoints

@app.get("/version")
def version():
    return {"app": "SealedPost", "app_version": APP_VERSION, "server_id": db.server_id()}


@app.post("/register")
def register(body: RegisterBody):
    check_app_version(body.app_version)
    if not db.create_user(body.username.lower(), body.display_name.strip(), body.password):
        raise HTTPException(status_code=409, detail="Username already taken")
    return {"ok": True}


@app.post("/login")
def login(body: LoginBody):
    if body.client != "admin-panel":
        check_app_version(body.app_version)
    username = body.username.lower()
    if not db.check_password(username, body.password):
        raise HTTPException(status_code=401, detail="Wrong username or password")
    user = db.get_user(username)
    if user["disabled"]:
        raise HTTPException(status_code=403, detail="This account has been disabled by an admin")
    return {
        "token": db.create_session(username),
        "user": {"username": username, "display_name": user["display_name"],
                 "is_admin": bool(user["is_admin"]),
                 "account": user["created_at"]},  # tells a recreated account from the deleted one
        "encryption": db.encryption_enabled(),
        "server_id": db.server_id(),
        **ca_service.address_for_apps(),
    }


@app.get("/session")
def session(me: str = Depends(current_user)):
    """Whose log-in token is this? The CA asks before it certifies anyone's key."""
    return {"username": me}


@app.post("/logout")
def logout(authorization: str = Header(default=""), me: str = Depends(current_user)):
    db.delete_session(authorization.removeprefix("Bearer ").strip())
    return {"ok": True}


@app.get("/users")
def users(me: str = Depends(current_user)):
    return [
        {"username": u["username"], "display_name": u["display_name"],
         "online": manager.is_online(u["username"]), "account": u["created_at"]}
        for u in db.list_users() if u["username"] != me
    ]


@app.get("/conversations")
def conversations(me: str = Depends(current_user)):
    return db.conversations_for(me)


@app.get("/messages/{peer}")
def messages(peer: str, me: str = Depends(current_user)):
    return db.conversation(me, peer.lower())


def _recipient(username: str) -> str:
    username = username.lower()
    user = db.get_user(username)
    if not user or user["disabled"]:
        raise HTTPException(status_code=404, detail=f"{username} does not exist or has been disabled")
    return username


@app.post("/messages", status_code=201)
async def send_message(body: MessageBody, me: str = Depends(current_user)):
    """Store a message and tell the recipient's app to fetch it."""
    to = _recipient(body.to)
    if db.encryption_enabled() and body.algorithm != ENCRYPTED_SCHEME:
        raise HTTPException(status_code=400,
                            detail="Encryption is turned on: unencrypted messages are refused")
    msg = db.add_message(me, to, body.algorithm, body.payload)
    await manager.send(to, {"type": "message", "id": msg["id"]})
    await manager.send(me, {"type": "sent", "client_id": body.client_id, "id": msg["id"]})
    return {"message": msg}


@app.get("/message/{msg_id}")
def receive_message(msg_id: int, me: str = Depends(current_user)):
    """One message, for its recipient (or for another device of the sender)."""
    msg = db.get_message(msg_id, me)
    if msg is None:
        raise HTTPException(status_code=404, detail="No such message")
    return {"message": msg}


@app.post("/handshakes", status_code=201)
async def send_handshake(body: HandshakeBody, me: str = Depends(current_user)):
    """Pass a key-exchange message on; it waits here if the recipient is offline."""
    to = _recipient(body.to)
    hs = db.add_handshake(me, to, body.algorithm, body.data)
    await manager.send(to, {"type": "handshake", "id": hs["id"]})
    return {"id": hs["id"]}


@app.get("/handshakes/{hs_id}")
def receive_handshake(hs_id: int, me: str = Depends(current_user)):
    """One key-exchange message. Until it is fetched, it is signalled again at every connection."""
    hs = db.get_handshake(hs_id, me)
    if hs is None:
        raise HTTPException(status_code=404, detail="No such key exchange")
    db.mark_handshake_delivered(hs_id)
    return {"handshake": hs}


@app.exception_handler(CAError)
def ca_error(_request, e: CAError):
    return JSONResponse(status_code=e.status, content={"detail": e.detail})


# ---------------------------------------------------------------- admin panel
# Web page at /admin; its API is under /admin/api and needs an admin account.

@app.get("/admin", include_in_schema=False)
def admin_page():
    # no-cache: browsers check for a newer page after an update
    return FileResponse(ADMIN_PAGE, headers={"Cache-Control": "no-cache"})


def _target(username: str, me: str, allow_self: bool = True) -> str:
    username = username.lower()
    if not db.get_user(username):
        raise HTTPException(status_code=404, detail="No such user")
    if not allow_self and username == me:
        raise HTTPException(status_code=400, detail="You can't do that to your own account")
    return username


@app.get("/admin/api/me")
def admin_me(me: str = Depends(current_admin)):
    return {"username": me, "display_name": db.get_user(me)["display_name"]}


@app.get("/admin/api/stats")
def admin_stats(me: str = Depends(current_admin)):
    return {**db.admin_stats(), "online": len(manager.sockets)}


@app.get("/admin/api/users")
def admin_users(me: str = Depends(current_admin)):
    return [{**u, "is_admin": bool(u["is_admin"]), "disabled": bool(u["disabled"]),
             "online": manager.is_online(u["username"])} for u in db.admin_users()]


@app.get("/admin/api/messages")
def admin_messages(limit: int = 50, me: str = Depends(current_admin)):
    return db.recent_messages(min(max(limit, 1), 500))


@app.get("/admin/api/encryption")
def admin_encryption(me: str = Depends(current_admin)):
    blocker = encryption_blocker()
    return {"enabled": db.encryption_enabled(), "can_enable": blocker is None, "reason": blocker}


@app.post("/admin/api/encryption")
async def admin_set_encryption(body: EncryptionBody, me: str = Depends(current_admin)):
    """The single switch: turn end-to-end encryption on or off for every user."""
    if body.enabled:
        blocker = await run_in_threadpool(encryption_blocker)
        if blocker:
            raise HTTPException(status_code=409, detail=f"Encryption can't be turned on: {blocker}")
    db.set_encryption_enabled(body.enabled)
    await manager.broadcast(encryption_state())  # every open app switches immediately
    return {"ok": True, "enabled": body.enabled}


@app.get("/admin/api/ca")
def admin_ca(me: str = Depends(current_admin)):
    return ca_service.status()


@app.get("/admin/api/certificates")
def admin_certificates(me: str = Depends(current_admin)):
    try:
        return ca_service.list_certificates()
    except CAError:
        return []  # /admin/api/ca reports the problem


@app.post("/admin/api/certificates/{serial}/revoke")
async def admin_revoke_certificate(serial: int, me: str = Depends(current_admin)):
    owner = await run_in_threadpool(ca_service.revoke, serial)
    # The owner must log in again (their app then makes a new key pair);
    # everyone else drops their sessions with the owner.
    if owner != me:
        db.delete_sessions(owner)
        manager.kick(owner)
    await manager.broadcast({"type": "certificate_revoked", "username": owner}, exclude=owner)
    return {"ok": True, "username": owner}


@app.post("/admin/api/users/{username}/disable")
async def admin_disable(username: str, me: str = Depends(current_admin)):
    username = _target(username, me, allow_self=False)
    db.set_disabled(username, True)
    db.delete_sessions(username)
    manager.kick(username)
    return {"ok": True}


@app.post("/admin/api/users/{username}/enable")
def admin_enable(username: str, me: str = Depends(current_admin)):
    db.set_disabled(_target(username, me), False)
    return {"ok": True}


@app.post("/admin/api/users/{username}/logout")
async def admin_force_logout(username: str, me: str = Depends(current_admin)):
    username = _target(username, me, allow_self=False)
    db.delete_sessions(username)
    manager.kick(username)
    return {"ok": True}


@app.post("/admin/api/users/{username}/password")
async def admin_reset_password(username: str, body: PasswordBody, me: str = Depends(current_admin)):
    username = _target(username, me)
    db.reset_password(username, body.password)
    if username != me:  # sign them out everywhere so the new password is needed
        db.delete_sessions(username)
        manager.kick(username)
    return {"ok": True}


@app.post("/admin/api/users/{username}/admin")
def admin_grant(username: str, me: str = Depends(current_admin)):
    db.set_admin(_target(username, me), True)
    return {"ok": True}


@app.post("/admin/api/users/{username}/unadmin")
def admin_revoke(username: str, me: str = Depends(current_admin)):
    db.set_admin(_target(username, me, allow_self=False), False)
    return {"ok": True}


@app.delete("/admin/api/users/{username}")
async def admin_delete(username: str, me: str = Depends(current_admin)):
    username = _target(username, me, allow_self=False)
    db.delete_sessions(username)
    manager.kick(username)
    db.delete_user(username)
    try:
        await run_in_threadpool(ca_service.revoke_user, username)
    except CAError:
        pass  # CA not running: the account is gone, so nobody can use the certificate through it
    await manager.broadcast({"type": "user_deleted", "username": username})
    return {"ok": True}


# ---------------------------------------------------------------- WebSocket
#
# Client -> server:
#   {"type": "typing",    "to": user}
#   {"type": "read",      "peer": user}                 # I've read everything from `peer`
#   (messages and handshakes are sent and received by HTTP, not here)
#
# Server -> client:
#   {"type": "message",   "id": int}                    # waiting: GET /message/{id}
#   {"type": "sent",      "client_id": str, "id": int}  # to all of the sender's devices
#   {"type": "typing",    "from": user}
#   {"type": "read",      "by": user, "ids": [...]}
#   {"type": "presence",  "username": user, "online": bool}
#   {"type": "handshake", "id": int}                    # waiting: GET /handshakes/{id}
#   {"type": "user_deleted", "username": user}           # an admin deleted this account
#   {"type": "certificate_revoked", "username": user}    # an admin revoked their certificate
#   {"type": "encryption", "enabled": bool, "scheme": name}  # on connect + when the admin flips it
#
# The server closes the socket with code 4401 when the session is no longer
# valid (logged out by an admin, account disabled or deleted).

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket, token: str = ""):
    me = db.user_for_token(token)
    await ws.accept()
    if not me:
        # Accept first so the app receives the close code and returns to login.
        await ws.close(code=CLOSE_SESSION_ENDED)
        return

    if manager.add(me, ws):
        await manager.broadcast({"type": "presence", "username": me, "online": True}, exclude=me)

    # Tell the app whether encryption is on (it also hears about every change).
    await ws.send_json(encryption_state())

    # Signal key-exchange messages that arrived while offline.
    for hs in db.pending_handshakes(me):
        await ws.send_json({"type": "handshake", "id": hs["id"]})

    try:
        while True:
            data = await ws.receive_json()
            kind = data.get("type")

            if kind == "typing":
                await manager.send(str(data.get("to", "")).lower(), {"type": "typing", "from": me})

            elif kind == "read":
                peer = str(data.get("peer", "")).lower()
                ids = db.mark_read(me, peer)
                if ids:
                    await manager.send(peer, {"type": "read", "by": me, "ids": ids})

    except (WebSocketDisconnect, RuntimeError, ValueError):
        pass
    finally:
        if manager.remove(me, ws):
            await manager.broadcast({"type": "presence", "username": me, "online": False})
