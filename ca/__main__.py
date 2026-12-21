"""Start the Certificate Authority:  python -m ca  [--port 8001] [--server http://127.0.0.1:8000]"""

import argparse
import os

import uvicorn

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SealedPost Certificate Authority")
    parser.add_argument("--host", default="0.0.0.0", help="0.0.0.0 = reachable from other devices")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--server", default="http://127.0.0.1:8000", help="the chat server's address")
    parser.add_argument("--init", action="store_true",
                        help="only create the CA and its trust/ certificate, then exit")
    args = parser.parse_args()
    os.environ["SEALEDPOST_SERVER_URL"] = args.server.rstrip("/")

    from . import server, store, x509
    store.admin_token()
    certificate, _ = server.ensure_ca()
    fingerprint = x509.fingerprint(certificate)
    print("\n  SealedPost Certificate Authority")
    print(f"  Certificate:  trust/sealedpost-ca-{fingerprint[:8]}.pem  (every device needs this file)")
    print(f"  Fingerprint:  {fingerprint}\n")
    if not args.init:
        uvicorn.run(server.app, host=args.host, port=args.port)
