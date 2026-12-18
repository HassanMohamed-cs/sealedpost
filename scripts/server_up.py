"""Exit 0 if a SealedPost server is already listening on this computer, 1 if not.

Used by the start-* launchers:  python scripts/server_up.py [port]
"""
import socket
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
with socket.socket() as s:
    s.settimeout(0.5)
    sys.exit(0 if s.connect_ex(("127.0.0.1", port)) == 0 else 1)
