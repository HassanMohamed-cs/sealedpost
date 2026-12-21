"""Lets apps on the same network find this server without typing its address.

The app broadcasts a small UDP packet ("SEALEDPOST_DISCOVER") to port 8000 of
every device on the network; this server answers with its address, e.g.
{"app": "SealedPost", "url": "http://192.168.1.20:8000", "app_version": 2}.
Like everything else in SealedPost it is plain text, visible in Wireshark.
"""

import json
import secrets
import socket
import threading

from algorithms.version import APP_VERSION

DISCOVERY_PORT = 8000          # UDP; the chat server itself uses TCP
REQUEST = b"SEALEDPOST_DISCOVER"
SERVER_ID = secrets.token_hex(4)   # lets the app tell one server reached two ways apart


def _address_for(peer_ip: str) -> str:
    """This computer's IP address as seen from `peer_ip` (the right network card)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((peer_ip, 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _serve(sock: socket.socket, http_port: int) -> None:
    while True:
        try:
            data, (peer_ip, peer_port) = sock.recvfrom(256)
        except OSError:
            continue
        if data.strip() != REQUEST:
            continue
        reply = {"app": "SealedPost", "url": f"http://{_address_for(peer_ip)}:{http_port}",
                 "app_version": APP_VERSION, "server_id": SERVER_ID}
        try:
            sock.sendto(json.dumps(reply).encode(), (peer_ip, peer_port))
        except OSError:
            pass


def start(http_port: int) -> bool:
    """Answer discovery requests in the background. Returns False if the port is taken."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", DISCOVERY_PORT))
    except OSError:
        sock.close()
        return False
    threading.Thread(target=_serve, args=(sock, http_port), daemon=True, name="discovery").start()
    return True
