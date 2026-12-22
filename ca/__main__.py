"""Start the Certificate Authority:  python -m ca  [--port 8001] [--server http://127.0.0.1:8000]"""

import argparse
import os
import sys

import uvicorn

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SealedPost Certificate Authority")
    parser.add_argument("--host", default="0.0.0.0", help="0.0.0.0 = reachable from other devices")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--server", default="http://127.0.0.1:8000", help="the chat server's address")
    parser.add_argument("--init", action="store_true",
                        help="only create the CA and its trust/ certificate, then exit")
    parser.add_argument("--new-ca", action="store_true",
                        help="create another CA although trust/ already has one; every device "
                             "then needs its certificate too")
    args = parser.parse_args()
    os.environ["SEALEDPOST_SERVER_URL"] = args.server.rstrip("/")

    from . import server, store, x509
    store.admin_token()
    try:
        certificate, _ = server.ensure_ca(new_ca=args.new_ca)
    except server.CAKeyMissing as e:
        sys.exit(f"""
  The Certificate Authority was NOT started: this computer doesn't have its private key.

  Devices already trust: {e}
  A new CA would not be trusted by any of them, so none was created.

  Do one of these:
    * Run the server on the computer that already has the CA.
    * To move the CA here, stop it on the old computer and copy its ca/data folder
      into this project's ca folder (privately, for example by USB, never on GitHub).
    * To create a new CA anyway, run start-ca with --new-ca, for example:  start-ca.bat --new-ca
      Every device then needs the new file from the trust folder.
""")
    fingerprint = x509.fingerprint(certificate)
    print("\n  SealedPost Certificate Authority")
    print(f"  Certificate:  trust/sealedpost-ca-{fingerprint[:8]}.pem  (every device needs this file)")
    print(f"  Fingerprint:  {fingerprint}\n")
    if not args.init:
        uvicorn.run(server.app, host=args.host, port=args.port)
