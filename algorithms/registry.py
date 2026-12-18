"""The schemes the app knows. The admin's encryption switch picks which one is used:
SealedPost when encryption is on, Plaintext when it is off."""

from .base import Algorithm
from .plaintext import Plaintext
from .sealedpost import SealedPost

ALGORITHMS: list[Algorithm] = [
    SealedPost(),
    Plaintext(),   # no encryption: kept for the before/after Wireshark demo
]


def get(name: str) -> Algorithm | None:
    return next((a for a in ALGORITHMS if a.name == name), None)
