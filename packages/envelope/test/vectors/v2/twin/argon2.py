"""Independent Argon2id (RFC 9106) in plain Python, on hashlib.blake2b. For the Liro v2 test vectors only: slow."""
import hashlib
import struct

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1


def _le32(n: int) -> bytes:
    return struct.pack("<I", n)


def _blake2b(data: bytes, n: int = 64) -> bytes:
    return hashlib.blake2b(data, digest_size=n).digest()


def _hprime(x: bytes, t: int) -> bytes:
    """H' (RFC 9106 section 3.3): variable-length hash built from BLAKE2b."""
    if t <= 64:
        return _blake2b(_le32(t) + x, t)
    r = -(-t // 32) - 2
    v = _blake2b(_le32(t) + x, 64)
    out = v[:32]
    for _ in range(2, r + 1):
        v = _blake2b(v, 64)
        out += v[:32]
    v = _blake2b(v, t - 32 * r)
    return out + v


def _rotr(v: int, n: int) -> int:
    return ((v >> n) | (v << (64 - n))) & M64


def _gb(v, a, b, c, d):
    v[a] = (v[a] + v[b] + 2 * (v[a] & M32) * (v[b] & M32)) & M64
    v[d] = _rotr(v[d] ^ v[a], 32)
    v[c] = (v[c] + v[d] + 2 * (v[c] & M32) * (v[d] & M32)) & M64
    v[b] = _rotr(v[b] ^ v[c], 24)
    v[a] = (v[a] + v[b] + 2 * (v[a] & M32) * (v[b] & M32)) & M64
    v[d] = _rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d] + 2 * (v[c] & M32) * (v[d] & M32)) & M64
    v[b] = _rotr(v[b] ^ v[c], 63)


def _perm(v):
    _gb(v, 0, 4, 8, 12)
    _gb(v, 1, 5, 9, 13)
    _gb(v, 2, 6, 10, 14)
    _gb(v, 3, 7, 11, 15)
    _gb(v, 0, 5, 10, 15)
    _gb(v, 1, 6, 11, 12)
    _gb(v, 2, 7, 8, 13)
    _gb(v, 3, 4, 9, 14)


def _g(x, y):
    """Compression G(X, Y) on 128-word blocks."""
    r = [a ^ b for a, b in zip(x, y)]
    z = list(r)
    for i in range(8):  # rows
        row = z[16 * i:16 * i + 16]
        _perm(row)
        z[16 * i:16 * i + 16] = row
    for i in range(8):  # columns of 128-bit registers
        idx = [16 * rr + 2 * i + k for rr in range(8) for k in (0, 1)]
        col = [z[j] for j in idx]
        _perm(col)
        for j, val in zip(idx, col):
            z[j] = val
    return [a ^ b for a, b in zip(z, r)]


def _to_block(b: bytes):
    return list(struct.unpack("<128Q", b))


def _from_block(w) -> bytes:
    return struct.pack("<128Q", *w)


def argon2id(password: bytes, salt: bytes, secret: bytes, ad: bytes, t: int, m_kib: int, p: int, taglen: int) -> bytes:
    version, ytype = 0x13, 2
    h0 = _blake2b(
        _le32(p) + _le32(taglen) + _le32(m_kib) + _le32(t) + _le32(version) + _le32(ytype)
        + _le32(len(password)) + password + _le32(len(salt)) + salt
        + _le32(len(secret)) + secret + _le32(len(ad)) + ad
    )
    m_prime = 4 * p * (m_kib // (4 * p))
    q = m_prime // p
    sl = q // 4
    mem = [[None] * q for _ in range(p)]
    for i in range(p):
        mem[i][0] = _to_block(_hprime(h0 + _le32(0) + _le32(i), 1024))
        mem[i][1] = _to_block(_hprime(h0 + _le32(1) + _le32(i), 1024))
    zero = [0] * 128
    for r in range(t):
        for s in range(4):
            for lane in range(p):
                data_indep = r == 0 and s < 2
                counter = 0
                addr = None

                def gen():
                    nonlocal counter, addr
                    counter += 1
                    inp = [r, lane, s, m_prime, t, ytype, counter] + [0] * 121
                    addr = _g(zero, _g(zero, inp))

                start = 2 if (r == 0 and s == 0) else 0
                if data_indep and r == 0 and s == 0:
                    gen()
                for idx in range(start, sl):
                    col = s * sl + idx
                    prev = mem[lane][col - 1] if col > 0 else mem[lane][q - 1]
                    if data_indep:
                        if idx % 128 == 0:
                            gen()
                        word = addr[idx % 128]
                    else:
                        word = prev[0]
                    j1, j2 = word & M32, word >> 32
                    l = lane if (r == 0 and s == 0) else j2 % p
                    if r == 0:
                        if s == 0:
                            area = idx - 1
                        elif l == lane:
                            area = s * sl + idx - 1
                        else:
                            area = s * sl - (1 if idx == 0 else 0)
                    else:
                        if l == lane:
                            area = q - sl + idx - 1
                        else:
                            area = q - sl - (1 if idx == 0 else 0)
                    x = (j1 * j1) >> 32
                    y = (area * x) >> 32
                    z = area - 1 - y
                    base = 0 if r == 0 else ((s + 1) * sl if s != 3 else 0)
                    ref = (base + z) % q
                    new = _g(prev, mem[l][ref])
                    if r > 0:
                        new = [a ^ b for a, b in zip(new, mem[lane][col])]
                    mem[lane][col] = new
    final = mem[0][q - 1]
    for lane in range(1, p):
        final = [a ^ b for a, b in zip(final, mem[lane][q - 1])]
    return _hprime(_from_block(final), taglen)
