# SealedPost
SealedPost is an end-to-end encrypted messaging app that lets two instances communicate securely over HTTP. A trusted Certificate Authority issues and renews X.509 certificates that bind each instance's identity to its public key. Before sending anything, an instance retrieves and verifies the recipient's certificate, then establishes a shared key using RSA. Messages are encrypted with AES-256 and protected against tampering. The core cryptography is written from scratch in Python for educational purposes and is not intended for production use.

## Layout
```
crypto/      primitives written from scratch (AES, SHA-256, HMAC, RSA, DH)
ca/          Certificate Authority (ca/authority.py)
algorithms/  SealedPost protocol + crypto hookup (primitives.py)
backend/     relay server, CA host, admin panel
frontend/    PySide6 desktop app (Windows + Mac)
```

## Run
Needs Python 3.11+. Double-click (first run installs everything):

| Windows | Mac | Does |
|---|---|---|
| `start-all.bat` | `start-all.command` | server + app |
| `start-app.bat` | `start-app.command` | app only |
| `start-server.bat` | `start-server.command` | server only |

Mac: run `chmod +x *.command` once. Server address: `http://127.0.0.1:8000` locally, or the address the server prints. Windows firewall: allow Python on private networks.

## Admin panel
`http://<server>:8000/admin`, login `admin` / `admin` (change it). Manage users, revoke certificates, and turn encryption on/off for everyone. The switch stays disabled until the crypto and CA are finished.

## Encryption
AES encrypts messages, DH agrees the key, RSA encrypts and signs the DH values, the CA certifies RSA keys, HKDF derives keys, HMAC detects tampering.

To finish it, fill in:
- `algorithms/primitives.py`: RSA and DH (AES, HMAC, HKDF already call `crypto/`), then `READY = True`
- `ca/authority.py`: `create_ca`, `issue_certificate`, `verify_certificate`, then `implemented = True`

## Wireshark
Traffic is plain `http`/`ws` on purpose. Filter `tcp.port == 8000` (loopback adapter if all on one PC). Toggle encryption in the admin panel to compare plaintext and ciphertext.
