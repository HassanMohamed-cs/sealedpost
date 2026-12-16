from crypto.aes.constants import (S_BOX, INV_S_BOX, BLOCK_SIZE, MIX_COLUMNS_MATRIX, INV_MIX_COLUMNS_MATRIX)

from crypto.aes.stateMatrix import validate_state

def get_byte_index(row, column):
    if not (0 <= row < 4 and 0 <= column < 4):
        raise IndexError("Row and column must be between 0 and 3")
    index = row + (4 * column)
    return index

def x02(byte):
    if byte & 0x80:
        return ((byte << 1) & 0xFF) ^ 0x1B

    return (byte << 1) & 0xFF

def x03(byte):
    return x02(byte) ^ byte

def x09(byte):
    return x02(x02(x02(byte))) ^ byte

def x0B(byte):
    return x02(x02(x02(byte))) ^ x02(byte) ^ byte

def x0D(byte):
    return x02(x02(x02(byte))) ^ x02(x02(byte)) ^ byte

def x0E(byte):
    return x02(x02(x02(byte))) ^ x02(x02(byte)) ^ x02(byte)

def sub_bytes(state):
    validate_state(state)

    result = bytearray(BLOCK_SIZE)

    for i in range(BLOCK_SIZE):
        row = (state[i] >> 4)
        col = state[i] & 0x0F
        result[i] = S_BOX[row][col]

    return bytes(result)

def inv_sub_bytes(state):
    validate_state(state)

    result = bytearray(BLOCK_SIZE)

    for i in range(BLOCK_SIZE):
        row = (state[i] >> 4)
        col = state[i] & 0x0F
        result[i] = INV_S_BOX[row][col]

    return bytes(result)

def shift_rows(state):
    validate_state(state)

    result = bytearray(BLOCK_SIZE)

    for row in range(4):
        for column in range(4):
            new_column = (column - row) % 4
            index = get_byte_index(row, column)
            new_index = get_byte_index(row, new_column)
            result[new_index] = state[index]

    return bytes(result)

def inv_shift_rows(state):
    validate_state(state)

    result = bytearray(BLOCK_SIZE)

    for row in range(4):
        for column in range(4):
            new_column = (column + row) % 4
            index = get_byte_index(row, column)
            new_index = get_byte_index(row, new_column)
            result[new_index] = state[index]

    return bytes(result)

def mix_columns(state):
    validate_state(state)

    result = bytearray(BLOCK_SIZE)

    for row in range(4):
        for column in range(4):
            value = 0

            for k in range(4):
                byte = state[get_byte_index(k, column)]
                coefficient = MIX_COLUMNS_MATRIX[row][k]

                if coefficient == 0x01:
                    product = byte
                elif coefficient == 0x02:
                    product = x02(byte)
                elif coefficient == 0x03:
                    product = x03(byte)

                value ^= product

            result[get_byte_index(row, column)] = value

    return bytes(result)

def inv_mix_columns(state):
    validate_state(state)

    result = bytearray(BLOCK_SIZE)

    for row in range(4):
        for column in range(4):
            value = 0

            for k in range(4):
                byte = state[get_byte_index(k, column)]
                coefficient = INV_MIX_COLUMNS_MATRIX[row][k]

                if coefficient == 0x09:
                    product = x09(byte)
                elif coefficient == 0x0B:
                    product = x0B(byte)
                elif coefficient == 0x0D:
                    product = x0D(byte)
                elif coefficient == 0x0E:
                    product = x0E(byte)

                value ^= product

            result[get_byte_index(row, column)] = value

    return bytes(result)

def add_round_key(state, round_key):
    validate_state(state)
    validate_state(round_key)

    result = bytearray(BLOCK_SIZE)

    for i in range(BLOCK_SIZE):
        result[i] = state[i] ^ round_key[i]

    return bytes(result)