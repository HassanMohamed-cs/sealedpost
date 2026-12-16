from crypto.aes.constants import BLOCK_SIZE

def pad(data):
    if not isinstance(data, bytes):
        raise TypeError("Data must be of type bytes")

    padding_length = BLOCK_SIZE - (len(data) % BLOCK_SIZE)

    return data + bytes([padding_length]) * padding_length


def unpad(data):
    padding_length = data[-1]

    return data[:-padding_length]
