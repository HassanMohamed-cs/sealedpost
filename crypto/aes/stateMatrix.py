from crypto.aes.constants import BLOCK_SIZE

def validate_state(state):
    if not isinstance(state, bytes):
        raise TypeError("AES state must be of type bytes")

    if len(state) != BLOCK_SIZE:
        raise ValueError(
            f"AES state must be exactly {BLOCK_SIZE} bytes, got {len(state)}"
        )


def get_byte(state, row, column):
    validate_state(state)
    if not (0 <= row < 4 and 0 <= column < 4):
        raise IndexError("Row and column must be between 0 and 3")

    index = row + (4 * column)
    return state[index]