"""Find SealedPost servers on the local network (see backend/discovery.py)."""

import json
import socket
import time

DISCOVERY_PORT = 8000
REQUEST = b"SEALEDPOST_DISCOVER"


def _local_ips() -> set[str]:
    ips = set()
    try:
        ips.update(ip for ip in socket.gethostbyname_ex(socket.gethostname())[2] if not ip.startswith("127."))
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return ips


def _targets() -> list[str]:
    targets = ["255.255.255.255", "127.0.0.1"]
    for ip in _local_ips():
        parts = ip.split(".")
        if len(parts) == 4:
            targets.append(".".join(parts[:3] + ["255"]))  # typical home/lab network (/24)
    return list(dict.fromkeys(targets))


def find_servers(timeout: float = 1.5) -> list[dict]:
    """Ask the network for SealedPost servers. Returns [{"url": ..., "app_version": ...}, ...]."""
    found: dict[str, dict] = {}   # server_id -> reply
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.2)
        for target in _targets():
            try:
                sock.sendto(REQUEST, (target, DISCOVERY_PORT))
            except OSError:
                pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = sock.recvfrom(1024)
                reply = json.loads(data)
            except (socket.timeout, OSError, ValueError):
                continue
            if not (isinstance(reply, dict) and reply.get("app") == "SealedPost" and reply.get("url")):
                continue
            key = reply.get("server_id") or reply["url"]
            # One server can answer twice (on 127.0.0.1 and on the network): keep the network address.
            if key not in found or "127.0.0.1" in found[key]["url"]:
                found[key] = reply
    return list(found.values())
