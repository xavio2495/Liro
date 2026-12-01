"""Self-checks for the twin primitives. Run: python3 -I check.py  (exits non-zero on any failure)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

import argon2  # noqa: E402
import keccak  # noqa: E402

fails = 0


def expect(name, got, want):
    global fails
    ok = got == want
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        fails += 1
        print("  got ", got.hex() if isinstance(got, bytes) else got)
        print("  want", want.hex() if isinstance(want, bytes) else want)


# 1. against hashlib
for n in (0, 1, 135, 136, 137, 271, 272, 1000):
    data = bytes((i * 7 + 1) & 0xFF for i in range(n))
    expect(f"sha3_256 len {n}", keccak.sha3_256(data), hashlib.sha3_256(data).digest())
    for out in (32, 64, 168, 300):
        expect(f"shake256 len {n} out {out}", keccak.shake256(data, out), hashlib.shake_256(data).digest(out))

# 2. NIST SP 800-185 KMAC256 sample #4 (key 40..5F, data 00..03, S = "My Tagged Application", L = 512)
key = bytes(range(0x40, 0x60))
want = bytes.fromhex(
    "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7"
    "F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"
)
expect("KMAC256 NIST sample 4", keccak.kmac256(key, bytes([0, 1, 2, 3]), 64, b"My Tagged Application"), want)

# 2b. Keccak-256 (EVM) known answers
expect("keccak256('')", keccak.keccak256(b""), bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"))
expect("keccak256('abc')", keccak.keccak256(b"abc"), bytes.fromhex("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"))
expect("keccak256 differs from sha3_256", keccak.keccak256(b"abc") != keccak.sha3_256(b"abc"), True)

# 3. cSHAKE with empty N and S is SHAKE
expect("cSHAKE256 empty == SHAKE256", keccak.cshake256(b"abc", 40), hashlib.shake_256(b"abc").digest(40))

# 4. Argon2id RFC 9106 section 5.3 test vector
expect(
    "Argon2id RFC 9106 vector",
    argon2.argon2id(
        password=bytes([1]) * 32, salt=bytes([2]) * 16, secret=bytes([3]) * 8, ad=bytes([4]) * 12,
        t=3, m_kib=32, p=4, taglen=32,
    ),
    bytes.fromhex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
)

# 5. Python's own scrypt-free sanity: Argon2id is deterministic and parameter sensitive
a = argon2.argon2id(b"pw", b"saltsaltsaltsalt", b"", b"", 2, 16, 1, 32)
b = argon2.argon2id(b"pw", b"saltsaltsaltsalt", b"", b"", 2, 16, 1, 32)
c = argon2.argon2id(b"pw", b"saltsaltsaltsalt", b"", b"", 3, 16, 1, 32)
expect("argon2id deterministic", a, b)
expect("argon2id t changes output", a != c, True)

sys.exit(1 if fails else 0)
