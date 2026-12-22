# SealedPost
SealedPost is an end-to-end encrypted messaging app that lets two instances communicate securely over HTTP. A trusted Certificate Authority issues and renews X.509 certificates that bind each instance's identity to its public key. Before sending anything, an instance retrieves and verifies the recipient's certificate, then agrees a shared key with Diffie-Hellman, signed with RSA. Messages are encrypted with AES-256 and protected against tampering. The core cryptography is written from scratch in Python for educational purposes and is not intended for production use.

## Layout
```
crypto/      primitives written from scratch (AES, SHA-256, HMAC, RSA, DH)
ca/          Certificate Authority: a separate program (X.509, CSR), port 8001
trust/       the CA's certificate, installed on every device in advance
algorithms/  SealedPost protocol + crypto hookup (primitives.py)
backend/     relay server and admin panel, port 8000
frontend/    PySide6 desktop app (Windows + Mac)
```

## Run
Needs Python 3.11+. Double-click (first run installs everything):

| Windows | Mac | Does |
|---|---|---|
| `start-all.bat` | `start-all.command` | server + app |
| `start-app.bat` | `start-app.command` | app only |
| `start-server.bat` | `start-server.command` | server + CA, no app |
| `start-ca.bat` | `start-ca.command` | CA only |

Mac: run `chmod +x *.command` once.

## Other devices
1. Start the server on one computer. On Windows, double-click `allow-network.bat` once so the firewall lets other devices in.
2. On each device, open the app and type the address the server window shows, or click **Find** to fill it in. The server's IP doesn't need to be fixed: if it changes, the apps find the server again and keep their keys.
3. Every device needs the CA's certificate, `trust/sealedpost-ca-….pem`, which the server computer creates on its first start. Commit and push it once, or copy it over. The app never downloads it, because an attacker could swap it. Always run the server on the same computer and never delete its `ca/data` (the CA's private key, not in git). To move the server, copy `ca/data` and `backend/chat.db` privately; without `ca/data` the CA won't start, because a second CA is never created while `trust/` holds one.
4. **Sign up** on any device. Every device and the server must run the same version: an out-of-date app is told to pull the latest code.

## Admin panel
`http://<server>:8000/admin`, login `admin` / `admin` (change it). Manage users, revoke certificates, and turn encryption on/off for everyone (off on a new server).

## Encryption
AES-256 encrypts messages, DH agrees the key, RSA signs the DH values (so nobody can swap them), the CA certifies RSA keys, HKDF derives the AES and HMAC keys, HMAC detects tampering.

- `crypto/`: the team's algorithms
- `algorithms/primitives.py`: connects them to the app
- `algorithms/sealedpost.py`: the protocol
- `ca/authority.py`, `ca/x509.py`: the CA's rules and the X.509/CSR encoding
- `frontend/vault.py`: encrypts keys and messages saved on the device, using the log-in password

## Wireshark
Traffic is plain `http`/`ws` on purpose. Filter `tcp.port == 8000 || tcp.port == 8001`; sent messages are `POST /messages`, received ones `GET /message/<id>` (use the loopback adapter if all on one PC). Toggle encryption in the admin panel to compare plaintext and ciphertext.
