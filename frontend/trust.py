"""The CA certificates this device trusts: the .pem files in the trust/ folder.

They are installed with the app, before the first connection. The app never
downloads one: on an unprotected network an attacker could swap in their own
CA, and every fake certificate would then look genuine.
"""

from pathlib import Path

from ca import authority

TRUST_DIR = Path(__file__).resolve().parent.parent / "trust"


def installed_roots() -> list[str]:
    """Every valid CA certificate installed on this device, as PEM text."""
    roots = []
    for path in sorted(TRUST_DIR.glob("*.pem")):
        try:
            text = path.read_text(encoding="ascii")
        except (OSError, ValueError):
            continue
        if authority.is_root(text):
            roots.append(text)
    return roots
