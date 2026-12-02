"""The Liro v2 envelope formulas (SPEC-ENVELOPE-V2, sections 1 to 6), written independently of the TypeScript code.

Only the parts the spec has frozen are here: framing, hashes, ids, contexts, the body key schedule, Padme and size
classes, and the chunk Merkle tree. Everything that still depends on an open G1 question (member entries, leaves,
manifest) is added after G1.
"""
import hashlib
import struct

import keccak

CHUNK_SIZE = 1 << 20
GCM_TAG = 16
MAX_U64 = (1 << 64) - 1


# ---- framing (identical to v1's Writer) -------------------------------------------------------------------------
def u8(n: int) -> bytes:
    if not 0 <= n <= 0xFF:
        raise ValueError("u8 out of range")
    return bytes([n])


def u32(n: int) -> bytes:
    if not 0 <= n <= 0xFFFFFFFF:
        raise ValueError("u32 out of range")
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    if not 0 <= n <= MAX_U64:
        raise ValueError("u64 out of range")
    return struct.pack(">Q", n)


def bytes_(b: bytes) -> bytes:
    return u32(len(b)) + b


def str_(s: str) -> bytes:
    return bytes_(s.encode("utf-8"))


def H(domain: str, *fields: bytes) -> bytes:
    """SHAKE256-32(str(domain) || bytes(f1) || ...): v1's hash() framing."""
    return keccak.shake256(str_(domain) + b"".join(bytes_(f) for f in fields), 32)


# ---- identifiers and contexts -----------------------------------------------------------------------------------
DOC_ID_DOMAIN = keccak.keccak256(b"liro/v2/doc-id")


def doc_id_epoch0(room_id: bytes, manifest_hash: bytes) -> bytes:
    """keccak256(abi.encode(DOC_ID_DOMAIN, roomId, manifestHash)): three 32-byte words (SPEC-CONTRACT-V2 2.2 step 8)."""
    assert len(room_id) == 32 and len(manifest_hash) == 32
    return keccak.keccak256(DOC_ID_DOMAIN + room_id + manifest_hash)


def body_ctx(chain_id: str, evm_chain_id: int, contract: bytes, room_id: bytes, doc_nonce: bytes,
             content_id: bytes, body_author: bytes, app_id: str, purpose: str) -> bytes:
    """Bound to docNonce, not docId: the epoch-0 docId is derived from a hash that contains bodyCommit (spec 3.2)."""
    assert len(contract) == 20 and len(content_id) == 16 and len(doc_nonce) == 16
    return H("liro/v2/body-ctx", chain_id.encode(), u64(evm_chain_id), contract, room_id,
             doc_nonce, content_id, body_author, app_id.encode(), purpose.encode())


def body_schedule(dek: bytes, ctx: bytes, salt16: bytes) -> dict:
    okm = keccak.kmac256(dek, ctx + salt16, 71, b"liro/v2/body")
    return {"okm": okm, "encKey": okm[0:32], "bodyCommit": okm[32:64], "noncePrefix": okm[64:71]}


def sidecar_schedule(dek: bytes, ctx: bytes, kind: int, index: int) -> dict:
    """Thumbnails (kind 2): keyed by the DEK."""
    okm = keccak.kmac256(dek, ctx + u8(kind) + u32(index), 39, b"liro/v2/sidecar")
    return {"okm": okm, "encKey": okm[0:32], "noncePrefix": okm[32:39]}


def roster_schedule(rk: bytes, ctx: bytes) -> dict:
    """The sealed roster (kind 1): keyed by the member-only roster key RK, never by the DEK."""
    okm = keccak.kmac256(rk, ctx + u8(1) + u32(0), 39, b"liro/v2/roster")
    return {"okm": okm, "encKey": okm[0:32], "noncePrefix": okm[32:39]}


def roster_key_commit(rk: bytes, ctx: bytes) -> bytes:
    return H("liro/v2/roster-key", rk, ctx)


# ---- Padme and size classes -------------------------------------------------------------------------------------
def padme(length: int) -> int:
    if length < 2:
        return length
    e = length.bit_length() - 1
    s = e.bit_length()  # floor(log2 e) + 1 for e >= 1
    z = e - s
    mask = (1 << z) - 1
    return (length + mask) & ~mask


def is_padded_size(role: str, size: int) -> bool:
    if role in ("body", "sidecar", "roster"):
        n = -(-size // (CHUNK_SIZE + GCM_TAG))
        p = size - GCM_TAG * n
        return n >= 1 and p >= 16 and -(-p // CHUNK_SIZE) == n and padme(p) == p
    if role in ("envelope", "request"):
        return 1 <= size <= 8 * 1024 * 1024
    raise ValueError("unknown role")


def chunk_count(padded_plain_len: int) -> int:
    return max(1, -(-padded_plain_len // CHUNK_SIZE))


def sized_padded(padded_plain_len: int) -> int:
    return padded_plain_len + GCM_TAG * chunk_count(padded_plain_len)


# ---- STREAM nonces and the chunk Merkle tree ---------------------------------------------------------------------
def stream_nonce(prefix7: bytes, index: int, last: bool) -> bytes:
    assert len(prefix7) == 7
    return prefix7 + u32(index) + u8(1 if last else 0)


def chunk_leaf(index: int, ct: bytes) -> bytes:
    return H("liro/v2/chunk", u8(0x00), u32(index), ct)


def chunk_node(left: bytes, right: bytes) -> bytes:
    return H("liro/v2/chunk-node", u8(0x01), left, right)


def merkle_root(leaves: list, node=chunk_node) -> bytes:
    n = len(leaves)
    if n == 0:
        raise ValueError("no leaves")
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return node(merkle_root(leaves[:k], node), merkle_root(leaves[k:], node))


def merkle_path(leaves: list, index: int, node=chunk_node) -> list:
    """Sibling hashes from the leaf up, each tagged 'L' or 'R' by the side the sibling is on."""
    n = len(leaves)
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if index < k:
        return merkle_path(leaves[:k], index, node) + [("R", merkle_root(leaves[k:], node))]
    return merkle_path(leaves[k:], index - k, node) + [("L", merkle_root(leaves[:k], node))]


def verify_path(leaf: bytes, path: list, root: bytes, node=chunk_node) -> bool:
    cur = leaf
    for side, sib in path:
        cur = node(cur, sib) if side == "R" else node(sib, cur)
    return cur == root


def index_hash(leaves: list) -> bytes:
    return H("liro/v2/chunk-index", b"".join(leaves))


def seeded(label: str, n: int) -> bytes:
    """Deterministic test bytes: SHAKE256 of an ASCII label. Never used as a secret."""
    return hashlib.shake_256(b"liro-v2-vector-seed/" + label.encode()).digest(n)


# ---- member tree (spec 7.2): keccak256 leaves and nodes ---------------------------------------------------------
LEAF_TAG = b"liro/v2/leaf"
KIND_MEMBER, KIND_LINK, KIND_DUMMY = 1, 2, 3


def member_commit(salt16: bytes, address: str, key_hash: bytes, card_hash: bytes) -> bytes:
    return H("liro/v2/member", salt16, address.encode(), key_hash, card_hash)


def link_commit(link_id: bytes, fetch_token: bytes) -> bytes:
    return H("liro/v2/link-commit", link_id, H("liro/v2/fetch-hash", fetch_token))


def dummy_commit(random32: bytes) -> bytes:
    return H("liro/v2/dummy", random32)


def member_leaf(kind: int, commit: bytes, expires_at: int, account20: bytes = bytes(20)) -> bytes:
    """leaf = keccak256(0x00 || 'liro/v2/leaf' || kind || commit || u64 expiresAt || account20): 74 bytes of preimage.
    account20 is the member's 20-byte account (zeros for link and dummy leaves) so attestAccess can bind a proof to msg.sender."""
    assert kind in (1, 2, 3) and len(commit) == 32 and len(account20) == 20
    return keccak.keccak256(b"\x00" + LEAF_TAG + u8(kind) + commit + u64(expires_at) + account20)


def tree_node(left: bytes, right: bytes) -> bytes:
    return keccak.keccak256(b"\x01" + left + right)


def pad_leaves(leaves: list, dummies: list) -> list:
    """Sort ascending (bytewise), then pad with the given dummy leaves up to the next power of two."""
    out = sorted(leaves)
    assert len(set(out)) == len(out), "duplicate leaves"
    need = 1
    while need < len(out):
        need *= 2
    need = max(need, 1)
    extra = need - len(out)
    assert len(dummies) >= extra
    return sorted(out + dummies[:extra])


def tree_root(leaves: list) -> bytes:
    n = len(leaves)
    assert n and n & (n - 1) == 0, "a perfect tree needs a power-of-two leaf count"
    level = list(leaves)
    while len(level) > 1:
        level = [tree_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def committed_root(leaves: list) -> bytes:
    """What is committed on chain and written in the manifest: keccak256(u8(depth) || treeRoot), depth = log2(leaf count).
    A proof of any other depth cannot reach it, so an interior node can never be presented as a leaf."""
    depth = len(leaves).bit_length() - 1
    return keccak.keccak256(u8(depth) + tree_root(leaves))


def tree_path(leaves: list, index: int) -> list:
    """Siblings from the leaf up; the side is given by the bits of the index (0 = leaf is the left child)."""
    level = list(leaves)
    out = []
    idx = index
    while len(level) > 1:
        out.append(level[idx ^ 1])
        level = [tree_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return out


# ---- link entries (spec 8) --------------------------------------------------------------------------------------
import argon2  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402


def link_secret(mode: int, link_key: bytes = b"", password: bytes = b"", salt16: bytes = b"", t: int = 2, m_kib: int = 64, p: int = 1) -> bytes:
    """mode 1 = key (s = linkKey), 2 = password (Argon2id), 3 = key+password (KMAC of linkKey over the Argon2id output)."""
    if mode == 1:
        return link_key
    out = argon2.argon2id(password, salt16, b"", b"", t, m_kib, p, 32)
    if mode == 2:
        return out
    return keccak.kmac256(link_key, out, 32, b"liro/v2/link-2f")


def link_wrap(s: bytes, doc_ctx: bytes, link_id: bytes, dek: bytes) -> dict:
    kek = keccak.kmac256(s, doc_ctx + link_id, 32, b"liro/v2/link-kek")
    nonce = keccak.kmac256(s, doc_ctx + link_id, 12, b"liro/v2/link-nonce")
    aad = H("liro/v2/link", doc_ctx, link_id)
    fetch = keccak.kmac256(s, link_id, 32, b"liro/v2/link-fetch")
    return {"kek": kek, "nonce": nonce, "aad": aad, "wrap": AESGCM(kek).encrypt(nonce, dek, aad), "fetchToken": fetch}


# ---- roster sidecar (spec 9) -------------------------------------------------------------------------------------
def roster_plain(records: list) -> bytes:
    """records: (leafHash32, salt16, expiresAt, cardBytes), sorted ascending by leafHash."""
    out = str_("LIRO-ROSTER/1") + u32(len(records))
    for leaf, salt, exp, card in records:
        assert len(leaf) == 32 and len(salt) == 16
        out += leaf + salt + u64(exp) + bytes_(card)
    return out


def roster_leaf(leaf: bytes, salt: bytes, exp: int, card: bytes) -> bytes:
    return H("liro/v2/roster-leaf", leaf, salt, u64(exp), card)


def roster_node(left: bytes, right: bytes) -> bytes:
    return H("liro/v2/roster-node", u8(0x01), left, right)


def roster_root(records: list) -> bytes:
    return merkle_root([roster_leaf(*r) for r in records], roster_node)


# ---- manifest v2 (spec 10.1) ------------------------------------------------------------------------------------
def fixed(b: bytes, n: int) -> bytes:
    assert len(b) == n, (len(b), n)
    return b


def uris_bytes(uris: list) -> bytes:
    return u8(len(uris)) + b"".join(str_(u) for u in uris)


def signer_bytes(ref: dict) -> bytes:
    if ref["kind"] == 1:
        return u8(1) + str_(ref["account"])
    if ref["kind"] == 2:
        return u8(2) + str_(ref["account"]) + fixed(ref["deviceCardHash"], 32)
    return u8(3) + bytes_(ref["publicKey"])


def manifest_bytes(m: dict) -> bytes:
    out = str_("liro/v2/manifest") + u8(2)
    out += str_(m["chainId"]) + u64(m["evmChainId"]) + fixed(m["contract"], 20) + fixed(m["roomId"], 32)
    out += fixed(m["docIdField"], 32) + fixed(m["docNonce"], 16) + str_(m["appId"]) + str_(m["purpose"])
    out += u64(m["epoch"]) + fixed(m["prevManifestHash"], 32) + u8(m["privacyMode"]) + signer_bytes(m["signer"])
    out += fixed(m["memberRoot"], 32) + u32(m["bucket"]) + u32(len(m["leaves"])) + b"".join(fixed(l, 32) for l in m["leaves"])
    out += u32(len(m["members"]))
    for mem in m["members"]:
        out += fixed(mem["tag"], 16)
        if m["privacyMode"] == 0:
            o = mem["open"]
            out += str_(o["address"]) + fixed(o["keyHash"], 32) + fixed(o["salt"], 16) + fixed(o["cardHash"], 32) + u64(o["expiresAt"])
        out += bytes_(mem["entry"])
    out += u32(len(m["links"]))
    for l in m["links"]:
        out += fixed(l["linkId"], 16) + u8(l["mode"]) + u64(l["expiresAt"])
        if l["mode"] != 1:
            a = l["argon2"]
            out += u32(a["mKiB"]) + u32(a["t"]) + u32(a["p"]) + fixed(a["salt"], 16)
        out += bytes_(l["wrap"])
    b = m["body"]
    out += fixed(b["contentId"], 16) + fixed(b["bodyAuthor"], 32) + fixed(b["salt"], 16) + u32(b["chunkSize"]) + u32(b["chunkCount"])
    out += u64(b["sizePadded"]) + fixed(b["root"], 32) + fixed(b["indexHash"], 32) + uris_bytes(b["uris"])
    out += u32(len(m["sidecars"]))
    for sc in m["sidecars"]:
        out += u8(sc["kind"]) + u32(sc["index"]) + u64(sc["sizePadded"]) + fixed(sc["root"], 32) + uris_bytes(sc["uris"])
    r = m["roster"]
    out += u8(r["kind"]) + u64(r["sizePadded"]) + fixed(r["root"], 32) + uris_bytes(r["uris"])
    out += fixed(m["rosterRoot"], 32) + fixed(m["rosterKeyCommit"], 32) + fixed(m["bodyCommit"], 32)
    return out


# ---- access receipts (spec 7.5): body, signed bytes, leaf, and the RFC 9162 tree over keccak256 ----------------------
RECEIPT_TAG = "LIRO-RECEIPT/1"
RECEIPT_LEAF_TAG = b"liro/v2/receipt-leaf"
RECEIPT_PROOF_TAG = "LIRO-RECEIPTPROOF/1"
MLDSA87_SIG = 4627


def receipt_body(room_id: bytes, doc_id: bytes, content_id: bytes, kind: int, ts: int, card_hash: bytes) -> bytes:
    assert len(room_id) == 32 and len(doc_id) == 32 and len(content_id) == 16 and len(card_hash) == 32 and kind in (1, 2)
    return str_(RECEIPT_TAG) + room_id + doc_id + content_id + u8(kind) + u64(ts) + card_hash


def receipt_signed(body: bytes, signature: bytes) -> bytes:
    assert len(signature) == MLDSA87_SIG
    return bytes_(body) + bytes_(signature)


def receipt_leaf(signed: bytes) -> bytes:
    return keccak.keccak256(b"\x00" + RECEIPT_LEAF_TAG + signed)


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def receipt_tree_root(leaves: list) -> bytes:
    n = len(leaves)
    assert 1 <= n <= 65536
    if n == 1:
        return leaves[0]
    k = _split(n)
    return tree_node(receipt_tree_root(leaves[:k]), receipt_tree_root(leaves[k:]))


def receipt_root(leaves: list) -> bytes:
    """What anchorReceipts records as root: keccak256(u32 count || treeRoot), so the count is bound to the root."""
    return keccak.keccak256(u32(len(leaves)) + receipt_tree_root(leaves))


def receipt_path(leaves: list, index: int) -> list:
    """RFC 9162 audit path: sibling hashes from the leaf up."""
    n = len(leaves)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return receipt_path(leaves[:k], index) + [receipt_tree_root(leaves[k:])]
    return receipt_path(leaves[k:], index - k) + [receipt_tree_root(leaves[:k])]


def receipt_verify_path(leaf: bytes, index: int, count: int, path: list, root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2, written from the RFC text."""
    if not (1 <= count <= 65536 and 0 <= index < count):
        return False
    fn, sn, r = index, count - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = tree_node(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = tree_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and keccak.keccak256(u32(count) + r) == root


def receipt_proof(signed: bytes, index: int, count: int, path: list) -> bytes:
    return str_(RECEIPT_PROOF_TAG) + bytes_(signed) + u32(index) + u32(count) + u8(len(path)) + b"".join(path)


# ---- sponsor vouchers (spec 7.6) ----------------------------------------------------------------------------------------
VOUCHER_TAG = "LIRO-VOUCHER/1"


def voucher_body(voucher_id: bytes, room_id: bytes, issuer: str, max_bytes: int, max_ops: int, issued_at: int, expires_at: int) -> bytes:
    assert len(voucher_id) == 16 and len(room_id) == 32 and 1 <= max_bytes <= MAX_U64 and 1 <= max_ops <= 0xFFFFFFFF
    assert issued_at < expires_at and expires_at - issued_at <= 366 * 86400
    return str_(VOUCHER_TAG) + voucher_id + room_id + str_(issuer) + u64(max_bytes) + u32(max_ops) + u64(issued_at) + u64(expires_at)


def voucher_signed(body: bytes, signature: bytes) -> bytes:
    assert len(signature) == MLDSA87_SIG
    return bytes_(body) + bytes_(signature)


# ---- directory email consent (spec 7.7) ---------------------------------------------------------------------------------
DIR_EMAIL_TAG = "LIRO-DIREMAIL/1"


def dir_email_body(email_hash: bytes, account: str, chain_id: str, issued_at: int, expires_at: int) -> bytes:
    assert len(email_hash) == 32 and 0 < len(chain_id) <= 64
    assert issued_at < expires_at and expires_at - issued_at <= 30 * 86400
    return str_(DIR_EMAIL_TAG) + email_hash + str_(account) + str_(chain_id) + u64(issued_at) + u64(expires_at)
