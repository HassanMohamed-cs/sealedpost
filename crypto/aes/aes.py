from crypto.aes.constants import NUM_ROUNDS
from crypto.aes.transformations import sub_bytes, inv_sub_bytes, shift_rows, inv_shift_rows, mix_columns, inv_mix_columns, add_round_key

from crypto.aes.keyExpansion import key_expansion


def encrypt_block_with_round_keys(plaintext, round_keys):
    state = add_round_key(plaintext, round_keys[0])

    for round_num in range(1, NUM_ROUNDS):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[round_num])

    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[NUM_ROUNDS])

    return state


def encrypt_block(plaintext, key):
    round_keys = key_expansion(key)
    return encrypt_block_with_round_keys(plaintext, round_keys)


def decrypt_block(ciphertext, key):
    round_keys = key_expansion(key)

    state = add_round_key(ciphertext, round_keys[NUM_ROUNDS])

    for round_num in range(NUM_ROUNDS - 1, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[round_num])
        state = inv_mix_columns(state)

    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])

    return state