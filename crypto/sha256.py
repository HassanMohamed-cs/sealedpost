RCON = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    ,   0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    ,   0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    ,   0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    ,   0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    ,   0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    ,   0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    ,   0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xffffffff

def sha256(data: bytes) -> bytes:
    """Compute the SHA-256 hash of the input data.

    Args:
        data (bytes): The input data to hash.

    Returns:
        bytes: The SHA-256 hash of the input data.
    """
    hn = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    bit_length = len(data) * 8
    data = bytearray(data)
    data.append(0x80)
    current_length = len(data)
    while current_length % 64 != 56:
        data.append(0x00)
        current_length = len(data)
    data.extend(bit_length.to_bytes(8,"big"))
    for i in range(0, len(data), 64):
        block = data[i:i + 64]
        w = [int.from_bytes(block[j:j+4], "big") for j in range(0,64,4)]
        for j in range(16, 64):
            s0 = (rotr(w[j-15], 7) ^ rotr(w[j-15], 18) ^ (w[j-15] >> 3))
            s1 = (rotr(w[j-2], 17) ^ rotr(w[j-2], 19) ^ (w[j-2] >> 10))
            w.append((w[j-16] + s0 + w[j-7] + s1) & 0xffffffff)
        [a,b,c,d,e,f,g,h] = hn
        for t in range(0,64):
            s1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)
            ch = (e & f) ^ ((~e) & g)
            t1 = (h + s1 + ch + RCON[t] + w[t]) & 0xffffffff
            s0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & 0xffffffff
            h = g
            g = f
            f = e
            e = (d + t1) & 0xffffffff
            d = c
            c = b
            b = a
            a = (t1 + t2) & 0xffffffff
        hn[0] = (hn[0] + a) & 0xffffffff
        hn[1] = (hn[1] + b) & 0xffffffff
        hn[2] = (hn[2] + c) & 0xffffffff
        hn[3] = (hn[3] + d) & 0xffffffff
        hn[4] = (hn[4] + e) & 0xffffffff
        hn[5] = (hn[5] + f) & 0xffffffff
        hn[6] = (hn[6] + g) & 0xffffffff
        hn[7] = (hn[7] + h) & 0xffffffff
    return b"".join(val.to_bytes(4,"big") for val in hn)

def hmac(key: bytes, message: bytes) -> bytes:
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b'\x00')
    opad = bytes((x^0x5c) for x in key)
    ipad = bytes((x^0x36) for x in key)
    return sha256(opad + sha256(ipad + message))

def hkdf(ikm: bytes, length: int = 32, info: bytes = b"", salt: bytes = b"") -> bytes:
    """Derive a key using HKDF with SHA-256.

    Args:
        ikm (bytes): Input keying material.
        length (int): Length of the derived key in bytes. Default is 32.
        info (bytes): Optional context and application specific information. Default is empty.
        salt (bytes): Optional salt value. Default is empty.

    Returns:
        bytes: The derived key of specified length.
    """
    if not salt:
        salt = b'\x00' * 32
    prk = hmac(salt, ikm)
    okm = b""
    previous_block = b""
    for i in range(1, -(-length // 32) + 1):
        previous_block = hmac(prk, previous_block + info + bytes([i]))
        okm += previous_block
    return okm[:length]

if __name__ == "__main__":
    val = input("Enter your string: ")
    print(sha256(bytes(val.encode("utf-8"))).hex())