import secrets
from crypto.aes.constants import BLOCK_SIZE, KEY_SIZE
from crypto.aes.aes import encrypt_block_with_round_keys

NONCE_SIZE = 12
MAX_COUNTER_VALUE = 0xFFFFFFFF
MAX_BLOCKS_PER_NONCE = 0x100000000

def generate_nonce():
    return secrets.token_bytes(NONCE_SIZE)

def validate_round_keys(round_keys):
    if not isinstance(round_keys, (tuple, list)):
        raise TypeError("Round keys must be a tuple or list")

    if len(round_keys) != 15:
        raise ValueError("AES-256 must have exactly 15 round keys")

    for round_key in round_keys:
        if not isinstance(round_key, bytes) or len(round_key) != BLOCK_SIZE:
            raise ValueError("Each round key must be exactly 16 bytes")

def create_counter_block(nonce, counter):
    if not isinstance(nonce, bytes):
        raise TypeError("Nonce must be of type bytes")

    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be exactly {NONCE_SIZE} bytes")

    if not isinstance(counter, int) or isinstance(counter, bool):
        raise TypeError("Counter must be an integer")

    if not 0 <= counter <= MAX_COUNTER_VALUE:
        raise ValueError("Counter must be a 32-bit unsigned integer")

    return nonce + counter.to_bytes(4, byteorder="big")


def crypt_ctr(data, round_keys):
    validate_round_keys(round_keys)

    if isinstance(data, bytes):
        chunks = []
        max_chunk_size = MAX_BLOCKS_PER_NONCE * BLOCK_SIZE

        for start in range(0, len(data), max_chunk_size):
            data_chunk = data[start:start + max_chunk_size]
            nonce = generate_nonce()
            encrypted_chunk = bytearray()

            number_of_blocks = (
                len(data_chunk) + BLOCK_SIZE - 1
            ) // BLOCK_SIZE

            for block_index in range(number_of_blocks):
                counter_block = create_counter_block(nonce, block_index)

                keystream = encrypt_block_with_round_keys(counter_block, round_keys)
                start_index = block_index * BLOCK_SIZE
                block = data_chunk[start_index:start_index + BLOCK_SIZE]

                for i in range(len(block)):
                    encrypted_chunk.append(block[i] ^ keystream[i])

            chunks.append((nonce, bytes(encrypted_chunk)))

        return chunks

    if isinstance(data, list):
        plaintext = bytearray()

        for nonce, ciphertext in data:
            if not isinstance(ciphertext, bytes):
                raise TypeError("Ciphertext must be of type bytes")

            number_of_blocks = (
                len(ciphertext) + BLOCK_SIZE - 1
            ) // BLOCK_SIZE

            if number_of_blocks > MAX_BLOCKS_PER_NONCE:
                raise ValueError("Counter overflow")

            for block_index in range(number_of_blocks):
                counter_block = create_counter_block(nonce, block_index)
                keystream = encrypt_block_with_round_keys(counter_block, round_keys)
                start_index = block_index * BLOCK_SIZE
                block = ciphertext[start_index:start_index + BLOCK_SIZE]

                for i in range(len(block)):
                    plaintext.append(block[i] ^ keystream[i])

        return bytes(plaintext)

    raise TypeError("Data must be bytes or a list of encrypted chunks")