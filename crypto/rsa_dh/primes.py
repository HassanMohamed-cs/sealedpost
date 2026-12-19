import secrets
SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53)

def is_probable_prime(n: int, k: int = 40) -> bool:
    """Use Miller-Rabin to test if n is prime.

    Args:
        n (int): The number to test for primality.
        k (int): The number of iterations for the Miller-Rabin test. More iterations increase accuracy.

    Returns:
        bool: True if n is probably prime, False if n is composite.
    """
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    r, d = 0, n - 1
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits: int) -> int:
    """Generate a random prime number with the specified bit length.

    Args:
        bits (int): The bit length of the prime number to generate.

    Returns:
        int: A random prime number with the specified bit length.
    """
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate