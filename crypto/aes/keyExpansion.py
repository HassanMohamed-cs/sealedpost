from crypto.aes.constants import S_BOX, RCON,KEY_SIZE, NUM_ROUND_KEYS

def rot_word(word):
    if not isinstance(word, bytes):
        raise TypeError("Word must be of type bytes")

    if len(word) != 4:
        raise ValueError("Word must be exactly 4 bytes")

    return word[1:] + word[:1]

def sub_word(word):
    if not isinstance(word, bytes):
        raise TypeError("Word must be of type bytes")

    if len(word) != 4:
        raise ValueError("Word must be exactly 4 bytes")

    result = bytearray(4)

    for i in range(4):
        row = (word[i] >> 4)
        col = word[i] & 0x0F
        result[i] = S_BOX[row][col]

    return bytes(result)

def xor_W(word1, word2):
    if not isinstance(word1, bytes) or not isinstance(word2, bytes):
        raise TypeError("Both words must be of type bytes")

    if len(word1) != 4 or len(word2) != 4:
        raise ValueError("Both words must be exactly 4 bytes")

    result = bytearray(4)

    for i in range(4):
        result[i] = word1[i] ^ word2[i]

    return bytes(result)

def key_expansion(key):
    if not isinstance(key, bytes):
        raise TypeError("AES key must be of type bytes")

    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 key must be exactly {KEY_SIZE} bytes")

    words = []

    for i in range(0, KEY_SIZE, 4):
        words.append(key[i:i + 4])

    for i in range(8, NUM_ROUND_KEYS * 4):

        temp = words[i - 1]

        if i % 8 == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)

            round_constant = RCON[(i // 8) - 1]
            temp = xor_W(temp, round_constant)

        elif i % 8 == 4:
            temp = sub_word(temp)

        new_word = xor_W(words[i - 8], temp)

        words.append(new_word)

    round_keys = []

    for i in range(0, len(words), 4):
        round_key = (
            words[i] +
            words[i + 1] +
            words[i + 2] +
            words[i + 3]
        )

        round_keys.append(round_key)

    return tuple(round_keys)