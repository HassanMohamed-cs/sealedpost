"""Start the SealedPost backend:  python -m backend  [--port 8000]"""

import argparse
import socket

import uvicorn


def local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SealedPost server")
    parser.add_argument("--host", default="0.0.0.0", help="0.0.0.0 = reachable from other devices")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--make-admin", metavar="USERNAME",
                        help="give an existing account the admin role, then exit")
    args = parser.parse_args()

    if args.make_admin:
        from . import db
        name = args.make_admin.lower()
        if not db.get_user(name):
            raise SystemExit(f"No account named '{name}'")
        db.set_admin(name, True)
        raise SystemExit(f"'{name}' is now an admin")

    from . import ca_service, db, discovery
    print(f"\n  Other devices connect to:  http://{local_ip()}:{args.port}")
    print(f"  Admin panel:               http://{local_ip()}:{args.port}/admin")
    if discovery.start(args.port):
        print("  Apps on this network find this server with the Find button.")
    else:
        print(f"  (Find button unavailable: UDP port {discovery.DISCOVERY_PORT} is in use.)")
    if db.check_password(db.DEFAULT_ADMIN_USERNAME, db.DEFAULT_ADMIN_PASSWORD):
        print("  Default admin login:       admin / admin  (change it in the admin panel)")
    if not ca_service.status()["ready"]:
        print("  Certificate Authority:     NOT running. Start it with start-ca (needed for encryption).")
    print()
    uvicorn.run("backend.main:app", host=args.host, port=args.port, ws="websockets-sansio")
