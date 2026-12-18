from crypto.aes.constants import BLOCK_SIZE
from crypto.aes.padding import pad

def validate_state(state):
    if not isinstance(state, bytes):
        raise TypeError("AES state must be of type bytes")

    if len(state) > BLOCK_SIZE:
        raise ValueError(
            f"AES state cannot exceed {BLOCK_SIZE} bytes"
        )

    if len(state) < BLOCK_SIZE:
        state = pad(state)

    return state