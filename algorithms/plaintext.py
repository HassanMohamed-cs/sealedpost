from .base import Algorithm, CipherContext


class Plaintext(Algorithm):
    """No encryption at all. The message travels exactly as typed."""

    name = "Plaintext"
    description = "No encryption: messages are readable in Wireshark (for the demo)"
    implemented = True

    def encrypt(self, ctx: CipherContext, plaintext: str) -> str:
        return plaintext

    def decrypt(self, ctx: CipherContext, ciphertext: str) -> str:
        return ciphertext
