"""Independent Keccak-f[1600], SHAKE256, cSHAKE256 and KMAC256 (NIST SP 800-185) in plain Python.

Written for the Liro v2 test vectors: it shares no code with the TypeScript implementation (noble). It is checked
against hashlib (SHA3-256, SHAKE256) and against NIST sample values in check.py. Not for production use (slow, not
constant time).
"""

MASK = (1 << 64) - 1
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# rotation offsets r[x][y]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rol(v: int, n: int) -> int:
    n %= 64
    return ((v << n) | (v >> (64 - n))) & MASK if n else v


def keccak_f(a: list) -> None:
    """In-place Keccak-f[1600] on a 5x5 list of 64-bit lanes, a[x][y]."""
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= RC[rnd]


def _sponge(data: bytes, rate: int, suffix: int, outlen: int) -> bytes:
    """Absorb `data` with the given domain suffix byte (0x1F SHAKE, 0x04 cSHAKE, 0x06 SHA-3), squeeze `outlen` bytes."""
    state = [[0] * 5 for _ in range(5)]
    padded = bytearray(data)
    padded.append(suffix)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            state[i % 5][i // 5] ^= lane
        keccak_f(state)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += state[i % 5][i // 5].to_bytes(8, "little")
        if len(out) >= outlen:
            return bytes(out[:outlen])
        keccak_f(state)


RATE_256 = 136  # SHAKE256 / cSHAKE256 / KMAC256 rate in bytes (1088 bits)


def shake256(data: bytes, outlen: int) -> bytes:
    return _sponge(data, RATE_256, 0x1F, outlen)


def keccak256(data: bytes) -> bytes:
    """The original Keccak-256 (padding 0x01), as the EVM KECCAK256 opcode; NOT SHA3-256."""
    return _sponge(data, 136, 0x01, 32)


def sha3_256(data: bytes) -> bytes:
    return _sponge(data, 136, 0x06, 32)


def _left_encode(n: int) -> bytes:
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return bytes([len(b)]) + b


def _right_encode(n: int) -> bytes:
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return b + bytes([len(b)])


def _encode_string(s: bytes) -> bytes:
    return _left_encode(len(s) * 8) + s


def _bytepad(x: bytes, w: int) -> bytes:
    z = _left_encode(w) + x
    while len(z) % w:
        z += b"\x00"
    return z


def cshake256(x: bytes, outlen: int, n: bytes = b"", s: bytes = b"") -> bytes:
    if not n and not s:
        return shake256(x, outlen)
    return _sponge(_bytepad(_encode_string(n) + _encode_string(s), RATE_256) + x, RATE_256, 0x04, outlen)


def kmac256(key: bytes, msg: bytes, outlen_bytes: int, custom: bytes = b"") -> bytes:
    """KMAC256(K, X, L, S) with L = 8 * outlen_bytes bits. The XOF mode (L = 0) is deliberately not offered."""
    if outlen_bytes < 1:
        raise ValueError("KMAC output length must be at least one byte")
    new_x = _bytepad(_encode_string(key), RATE_256) + msg + _right_encode(outlen_bytes * 8)
    return cshake256(new_x, outlen_bytes, b"KMAC", custom)
