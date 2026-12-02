"""Generates (or checks) the frozen Liro v2 test vectors from the independent Python implementation.

  python3 -I gen.py            write ../<topic>.json
  python3 -I gen.py --check    regenerate in memory and fail on any byte difference with the committed files

The TypeScript tests consume these files; the twin is the generator, so the TypeScript implementation is the one
under test. Topics here are the ones SPEC-ENVELOPE-V2 has frozen; member entries, leaves, links, roster, manifest and
LIROPACK are added after gate G1.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import argon2  # noqa: E402
import keccak  # noqa: E402
import spec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
hx = lambda b: b.hex()  # noqa: E731


def case(id_, description, inputs, expected=None, reject=None):
    c = {"id": id_, "description": description, "inputs": inputs}
    if reject is not None:
        c["reject"] = reject
    else:
        c["expected"] = expected
    return c


def topic_kmac():
    cases = []
    key = bytes(range(0x40, 0x60))
    cases.append(case("nist-sample-4", "NIST SP 800-185 KMAC256 sample 4",
                      {"key": hx(key), "msg": "00010203", "outLen": 64, "custom": "My Tagged Application"},
                      {"out": hx(keccak.kmac256(key, bytes([0, 1, 2, 3]), 64, b"My Tagged Application"))}))
    dek, ctx, salt = spec.seeded("kmac/dek", 32), spec.seeded("kmac/ctx", 32), spec.seeded("kmac/salt", 16)
    s = spec.body_schedule(dek, ctx, salt)
    cases.append(case("body-schedule", "okm = KMAC256(DEK, bodyCtx||salt, 568 bits, liro/v2/body) split 32/32/7",
                      {"dek": hx(dek), "bodyCtx": hx(ctx), "salt16": hx(salt)},
                      {k: hx(v) for k, v in s.items()}))
    sc = spec.sidecar_schedule(dek, ctx, 2, 3)
    cases.append(case("sidecar-schedule-thumbnail", "thumbnail: okm = KMAC256(DEK, bodyCtx||2||index, 312 bits, liro/v2/sidecar)",
                      {"dek": hx(dek), "bodyCtx": hx(ctx), "kind": 2, "index": 3}, {k: hx(v) for k, v in sc.items()}))
    rk = spec.seeded("kmac/rk", 32)
    rs = spec.roster_schedule(rk, ctx)
    cases.append(case("roster-schedule", "roster: okm = KMAC256(RK, bodyCtx||1||0, 312 bits, liro/v2/roster); keyed by RK, not the DEK",
                      {"rk": hx(rk), "bodyCtx": hx(ctx)},
                      {**{k: hx(v) for k, v in rs.items()}, "rosterKeyCommit": hx(spec.roster_key_commit(rk, ctx)),
                       "sameAsDekKeyed": rs["okm"] == spec.roster_schedule(dek, ctx)["okm"]}))
    for name, custom in (("tag", b"liro/v2/tag"), ("link-kek", b"liro/v2/link-kek"), ("link-fetch", b"liro/v2/link-fetch"),
                         ("link-nonce", b"liro/v2/link-nonce")):
        k, x = spec.seeded(f"kmac/{name}/key", 32), spec.seeded(f"kmac/{name}/msg", 48)
        n = 16 if name == "tag" else 12 if name == "link-nonce" else 32
        cases.append(case(f"derive-{name}", f"KMAC256 with customisation {custom.decode()}",
                          {"key": hx(k), "msg": hx(x), "outLen": n, "custom": custom.decode()},
                          {"out": hx(keccak.kmac256(k, x, n, custom))}))
    # the output length is bound into KMAC: 32 bytes is not a prefix of 64 bytes
    k = spec.seeded("kmac/len/key", 32)
    a, b = keccak.kmac256(k, b"m", 32, b"s"), keccak.kmac256(k, b"m", 64, b"s")
    cases.append(case("length-is-bound", "the 32-byte output is NOT a prefix of the 64-byte output",
                      {"key": hx(k), "msg": "6d", "custom": "s"}, {"out32": hx(a), "out64": hx(b), "prefix": b[:32] == a}))
    return cases


def topic_ids():
    room, nonce = spec.seeded("ids/room", 32), spec.seeded("ids/nonce", 16)
    contract, content, author = spec.seeded("ids/contract", 20), spec.seeded("ids/content", 16), spec.seeded("ids/author", 32)
    ctx = spec.body_ctx("qorechain-diana", 9800, contract, room, nonce, content, author, "liro", "dataroom/doc")
    other = spec.body_ctx("qorechain-diana", 9801, contract, room, nonce, content, author, "liro", "dataroom/doc")
    mh0 = spec.seeded("ids/manifest-hash-0", 32)
    mh1 = spec.seeded("ids/manifest-hash-1", 32)
    d0 = spec.doc_id_epoch0(room, mh0)
    return [
        case("doc-id-domain", "DOC_ID_DOMAIN = keccak256('liro/v2/doc-id')", {}, {"domain": hx(spec.DOC_ID_DOMAIN)}),
        case("doc-id-epoch0", "docId = keccak256(DOC_ID_DOMAIN || roomId || manifestHash0) = keccak256(abi.encode(bytes32,bytes32,bytes32))",
             {"roomId": hx(room), "manifestHash": hx(mh0)}, {"docId": hx(d0)}),
        case("doc-id-depends-on-manifest", "a different epoch-0 manifest hash gives a different docId (anti-squat)",
             {"roomId": hx(room), "manifestHash": hx(mh1)}, {"docId": hx(spec.doc_id_epoch0(room, mh1)),
                                                              "equalsOther": spec.doc_id_epoch0(room, mh1) == d0}),
        case("body-ctx", "bodyCtx binds chain, evm chain id, contract, room, docNonce, content, author, app, purpose (not docId, not epoch)",
             {"chainId": "qorechain-diana", "evmChainId": 9800, "contract": hx(contract), "roomId": hx(room),
              "docNonce": hx(nonce), "contentId": hx(content), "bodyAuthor": hx(author), "appId": "liro", "purpose": "dataroom/doc"},
             {"bodyCtx": hx(ctx)}),
        case("body-ctx-other-chain", "the same document on EVM chain 9801 has a different bodyCtx",
             {"evmChainId": 9801}, {"bodyCtx": hx(other), "differs": ctx != other}),
    ]


def topic_leaves():
    salt = spec.seeded("leaves/salt", 16)
    kh, ch = spec.seeded("leaves/keyhash", 32), spec.seeded("leaves/cardhash", 32)
    acct = spec.seeded("leaves/acct", 20)
    cm = spec.member_commit(salt, "qor1alice0000000000000000000000000000000", kh, ch)
    link_id, tok = spec.seeded("leaves/linkid", 16), spec.seeded("leaves/fetchtoken", 32)
    lc = spec.link_commit(link_id, tok)
    dc = spec.dummy_commit(spec.seeded("leaves/dummy0", 32))
    cases = [
        case("member-commit", "commit = H('liro/v2/member', salt, address, keyHash, cardHash)",
             {"salt": hx(salt), "address": "qor1alice0000000000000000000000000000000", "keyHash": hx(kh), "cardHash": hx(ch)},
             {"commit": hx(cm)}),
        case("link-commit", "commit = H('liro/v2/link-commit', linkId, H('liro/v2/fetch-hash', fetchToken))",
             {"linkId": hx(link_id), "fetchToken": hx(tok)}, {"commit": hx(lc)}),
        case("dummy-commit", "commit = H('liro/v2/dummy', random32)", {"random": hx(spec.seeded("leaves/dummy0", 32))}, {"commit": hx(dc)}),
        case("leaf-member", "leaf = keccak256(0x00 || 'liro/v2/leaf' || kind || commit || u64 expiresAt || account20)",
             {"kind": 1, "commit": hx(cm), "expiresAt": 0, "account20": hx(acct)}, {"leaf": hx(spec.member_leaf(1, cm, 0, acct))}),
        case("leaf-member-expiring", "the expiry is part of the leaf",
             {"kind": 1, "commit": hx(cm), "expiresAt": 1_800_000_000, "account20": hx(acct)},
             {"leaf": hx(spec.member_leaf(1, cm, 1_800_000_000, acct))}),
        case("leaf-member-other-account", "a different account gives a different leaf (attestAccess binds the proof to msg.sender)",
             {"kind": 1, "commit": hx(cm), "expiresAt": 0, "account20": hx(spec.seeded("leaves/acct2", 20))},
             {"leaf": hx(spec.member_leaf(1, cm, 0, spec.seeded("leaves/acct2", 20))), "differs": spec.member_leaf(1, cm, 0, spec.seeded("leaves/acct2", 20)) != spec.member_leaf(1, cm, 0, acct)}),
        case("leaf-link", "link leaf, kind 2", {"kind": 2, "commit": hx(lc), "expiresAt": 0}, {"leaf": hx(spec.member_leaf(2, lc, 0))}),
        case("leaf-dummy", "dummy leaf, kind 3", {"kind": 3, "commit": hx(dc), "expiresAt": 0}, {"leaf": hx(spec.member_leaf(3, dc, 0))}),
    ]
    for n_members, n_links in ((1, 0), (3, 1), (4, 0), (5, 2)):
        real = [spec.member_leaf(1, spec.member_commit(spec.seeded(f"leaves/t/{n_members}/{i}", 16), f"qor1m{i}", kh, ch), 0,
                                 spec.seeded(f"leaves/t/acct/{n_members}/{i}", 20)) for i in range(n_members)]
        real += [spec.member_leaf(2, spec.link_commit(spec.seeded(f"leaves/t/l/{i}", 16), tok), 0) for i in range(n_links)]
        dummies = [spec.member_leaf(3, spec.dummy_commit(spec.seeded(f"leaves/t/d/{n_members}/{i}", 32)), 0) for i in range(8)]
        padded = spec.pad_leaves(real, dummies)
        root = spec.tree_root(padded)
        paths = {str(i): [hx(x) for x in spec.tree_path(padded, i)] for i in range(len(padded))}
        cases.append(case(f"tree-{n_members}m-{n_links}l", "sorted leaves padded with dummy leaves to a power of two; keccak tree",
                          {"realLeaves": [hx(x) for x in real], "dummyLeaves": [hx(x) for x in dummies]},
                          {"leaves": [hx(x) for x in padded], "root": hx(root), "committedRoot": hx(spec.committed_root(padded)),
                           "depth": len(padded).bit_length() - 1, "paths": paths}))
    return cases


def topic_links():
    doc_ctx, dek = spec.seeded("links/docctx", 32), spec.seeded("links/dek", 32)
    link_id, link_key, salt = spec.seeded("links/linkid", 16), spec.seeded("links/linkkey", 32), spec.seeded("links/salt", 16)
    cases = []
    for mode, name, pw in ((1, "key", b""), (2, "password", b"correct-horse-battery-staple"), (3, "key-password", b"correct-horse-battery-staple")):
        s = spec.link_secret(mode, link_key, pw, salt)
        w = spec.link_wrap(s, doc_ctx, link_id, dek)
        commit = spec.link_commit(link_id, w["fetchToken"])
        cases.append(case(f"mode-{name}", "link secret, KEK, nonce, AAD, wrap, fetch token, commitment and leaf (Argon2id test profile m=64 KiB, t=2, p=1)",
                          {"mode": mode, "linkKey": hx(link_key) if mode != 2 else "", "password": hx(pw), "salt": hx(salt),
                           "t": 2, "mKiB": 64, "p": 1, "docCtx": hx(doc_ctx), "linkId": hx(link_id), "dek": hx(dek), "expiresAt": 0},
                          {"s": hx(s), "kek": hx(w["kek"]), "nonce": hx(w["nonce"]), "aad": hx(w["aad"]), "wrap": hx(w["wrap"]),
                           "fetchToken": hx(w["fetchToken"]), "commit": hx(commit), "leaf": hx(spec.member_leaf(2, commit, 0))}))
    # a different DEK under the same link id and context gives a different docCtx in a real seal; here show that
    # the same (s, docCtx, linkId) with a different DEK keeps KEK and nonce but the wrap differs (the safety comes from docCtx)
    s1 = spec.link_secret(1, link_key)
    other_ctx = spec.seeded("links/docctx2", 32)
    a, b = spec.link_wrap(s1, doc_ctx, link_id, dek), spec.link_wrap(s1, other_ctx, link_id, dek)
    cases.append(case("other-context-other-kek-and-nonce", "a different docCtx (as a different DEK gives) changes the KEK and the nonce",
                      {"docCtx": hx(doc_ctx), "otherDocCtx": hx(other_ctx), "linkKey": hx(link_key), "linkId": hx(link_id), "dek": hx(dek)},
                      {"kekDiffers": a["kek"] != b["kek"], "nonceDiffers": a["nonce"] != b["nonce"]}))
    import re
    import unicodedata

    def canon(t: str) -> bytes:
        return "-".join(x for x in re.split(r"[\s,._-]+", unicodedata.normalize("NFKD", t).lower().strip()) if x).encode()

    typed = ["abandon-ability-able-about-above-absent-absorb", "Abandon Ability ABLE about  above absent absorb",
             "  abandon, ability, able, about, above, absent, absorb ", "ABANDON-ABILITY--ABLE-about-above-absent-absorb",
             "\uff21bandon ability"]
    cases.append(case("password-canonical", "the canonical password bytes: NFKD, lower case, words joined by one dash",
                      {"typed": typed}, {"bytes": [hx(canon(t)) for t in typed]}))
    return cases


def topic_roster():
    cases = []
    for n in (1, 2, 3, 5):
        recs = sorted(
            [(spec.seeded(f"roster/leaf/{n}/{i}", 32), spec.seeded(f"roster/salt/{n}/{i}", 16), 0 if i % 2 == 0 else 1_800_000_000 + i,
              spec.seeded(f"roster/card/{n}/{i}", 40 + 7 * i)) for i in range(n)], key=lambda r: r[0])
        cases.append(case(f"roster-{n}", "roster plaintext bytes and the roster Merkle root over (leafHash, salt, expiresAt, cardBytes)",
                          {"records": [{"leaf": hx(r[0]), "salt": hx(r[1]), "expiresAt": r[2], "card": hx(r[3])} for r in recs]},
                          {"plain": hx(spec.roster_plain(recs)), "root": hx(spec.roster_root(recs)),
                           "leaves": [hx(spec.roster_leaf(*r)) for r in recs]}))
    return cases


def topic_padme():
    lengths = [0, 1, 2, 3, 9, 10, 16, 100, 1000, 1025, 4096, 65535, 2**20 - 1, 2**20, 2**20 + 1, 5 * 2**20 + 5, 10**9]
    cases = [case(f"padme-{n}", "Padme(L)", {"length": n}, {"padded": spec.padme(n)}) for n in lengths]
    for plain in (16, 1000, 2**20, 2**20 + 5000, 3 * 2**20):
        p = spec.padme(plain)
        sz = spec.sized_padded(p)
        cases.append(case(f"size-{plain}", "ciphertext size = Padme(L) + 16 per chunk; isPaddedSize accepts it",
                          {"bundleLen": plain}, {"paddedPlain": p, "chunkCount": spec.chunk_count(p), "sizePadded": sz,
                                                 "isPaddedSize": spec.is_padded_size("body", sz)}))
    for size in (0, 1, 15, 31, 1000, 2**20 + 16, 2**20 + 17):
        cases.append(case(f"is-padded-{size}", "isPaddedSize('body', size)", {"role": "body", "size": size},
                          {"valid": spec.is_padded_size("body", size)}))
    for role, size in (("envelope", 0), ("envelope", 1), ("envelope", 8 * 2**20), ("envelope", 8 * 2**20 + 1)):
        cases.append(case(f"is-padded-{role}-{size}", "envelope/request: upper bound only", {"role": role, "size": size},
                          {"valid": spec.is_padded_size(role, size)}))
    return cases


def topic_stream():
    dek, ctx, salt = spec.seeded("stream/dek", 32), spec.seeded("stream/ctx", 32), spec.seeded("stream/salt", 16)
    sched = spec.body_schedule(dek, ctx, salt)
    aes = AESGCM(sched["encKey"])
    cases = []
    for name, plain_len, chunk in (("one-short-chunk", 40, 1 << 20), ("three-chunks-small", 700, 256), ("exact-multiple", 512, 256),
                                   ("last-partial", 600, 256)):
        # the spec fixes CHUNK_SIZE = 1 MiB; small chunk sizes here exercise the same code at tiny sizes and are
        # labelled as such: the TypeScript test passes the same chunk size to the internal function.
        plain = spec.seeded(f"stream/{name}", plain_len)
        parts = [plain[i:i + chunk] for i in range(0, len(plain), chunk)] or [b""]
        cts = []
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            nonce = spec.stream_nonce(sched["noncePrefix"], i, last)
            cts.append(aes.encrypt(nonce, part, ctx))
        leaves = [spec.chunk_leaf(i, ct) for i, ct in enumerate(cts)]
        cases.append(case(name, "STREAM AES-256-GCM, nonce = prefix7||u32(i)||last, AAD = bodyCtx",
                          {"dek": hx(dek), "bodyCtx": hx(ctx), "salt16": hx(salt), "chunkSize": chunk, "plaintext": hx(plain)},
                          {"encKey": hx(sched["encKey"]), "bodyCommit": hx(sched["bodyCommit"]),
                           "nonces": [hx(spec.stream_nonce(sched["noncePrefix"], i, i == len(parts) - 1)) for i in range(len(parts))],
                           "ciphertextChunks": [hx(c) for c in cts], "root": hx(spec.merkle_root(leaves)),
                           "indexHash": hx(spec.index_hash(leaves))}))
    # negative: the same plaintext chunk with the last flag stripped gives a different ciphertext, so a truncated
    # stream cannot be passed off as complete
    plain = spec.seeded("stream/neg", 100)
    c_last = aes.encrypt(spec.stream_nonce(sched["noncePrefix"], 0, True), plain, ctx)
    c_not = aes.encrypt(spec.stream_nonce(sched["noncePrefix"], 0, False), plain, ctx)
    cases.append(case("last-flag-changes-ciphertext", "flipping the last flag changes the ciphertext (truncation detectable)",
                      {"plaintext": hx(plain)}, {"lastTrue": hx(c_last), "lastFalse": hx(c_not), "equal": c_last == c_not}))
    # negative: wrong bodyCtx as AAD fails authentication
    cases.append(case("wrong-aad-rejected", "decrypting with a different bodyCtx must fail",
                      {"ciphertext": hx(c_last), "nonce": hx(spec.stream_nonce(sched["noncePrefix"], 0, True)),
                       "aad": hx(spec.seeded("stream/other-ctx", 32)), "key": hx(sched["encKey"])}, reject="CHUNK_AUTH_FAILED"))
    return cases


def topic_chunk_tree():
    cases = []
    for n in (1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 1000):
        cts = [spec.seeded(f"tree/ct/{n}/{i}", 24) for i in range(n)]
        leaves = [spec.chunk_leaf(i, ct) for i, ct in enumerate(cts)]
        root = spec.merkle_root(leaves)
        idxs = sorted({0, n - 1, n // 2})
        paths = {}
        for i in idxs:
            p = spec.merkle_path(leaves, i)
            assert spec.verify_path(leaves[i], p, root)
            paths[str(i)] = [[side, hx(h)] for side, h in p]
        cases.append(case(f"tree-{n}", "RFC 6962-shaped SHAKE tree: split at the largest power of two below n",
                          {"ciphertextChunks": [hx(c) for c in cts]},
                          {"leaves": [hx(l) for l in leaves], "root": hx(root), "indexHash": hx(spec.index_hash(leaves)),
                           "paths": paths}))
    # negative: reordered chunks give a different root
    cts = [spec.seeded(f"tree/neg/{i}", 24) for i in range(4)]
    a = spec.merkle_root([spec.chunk_leaf(i, c) for i, c in enumerate(cts)])
    b = spec.merkle_root([spec.chunk_leaf(i, c) for i, c in enumerate([cts[1], cts[0], cts[2], cts[3]])])
    cases.append(case("reorder-changes-root", "swapping two chunks changes the root",
                      {"ciphertextChunks": [hx(c) for c in cts]}, {"root": hx(a), "swappedRoot": hx(b), "equal": a == b}))
    return cases


def topic_argon2id():
    cases = [case("rfc9106", "RFC 9106 section 5.3 vector",
                  {"password": hx(bytes([1]) * 32), "salt": hx(bytes([2]) * 16), "secret": hx(bytes([3]) * 8),
                   "ad": hx(bytes([4]) * 12), "t": 3, "mKiB": 32, "p": 4, "taglen": 32},
                  {"tag": hx(argon2.argon2id(bytes([1]) * 32, bytes([2]) * 16, bytes([3]) * 8, bytes([4]) * 12, 3, 32, 4, 32))})]
    # the fast test profile the TypeScript tests use for link-mode vectors (m = 64 KiB, t = 2, p = 1)
    for i, pw in enumerate((b"correct horse battery", b"")):
        salt = spec.seeded(f"argon/{i}", 16)
        cases.append(case(f"test-profile-{i}", "m=64 KiB, t=2, p=1, 32-byte tag (test profile, not production)",
                          {"password": hx(pw), "salt": hx(salt), "t": 2, "mKiB": 64, "p": 1, "taglen": 32},
                          {"tag": hx(argon2.argon2id(pw, salt, b"", b"", 2, 64, 1, 32))}))
    return cases


TOPICS = {
    "kmac": topic_kmac, "ids": topic_ids, "leaves": topic_leaves, "links": topic_links, "roster": topic_roster, "padme": topic_padme, "stream": topic_stream,
    "chunk-tree": topic_chunk_tree, "argon2id": topic_argon2id,
}


def render(name, cases) -> str:
    return json.dumps({"topic": name, "version": 1, "cases": cases}, indent=2, sort_keys=True) + "\n"


def main(argv) -> int:
    check = "--check" in argv
    bad = 0
    for name, fn in TOPICS.items():
        text = render(name, fn())
        path = os.path.join(OUT, f"{name}.json")
        if check:
            have = open(path).read() if os.path.exists(path) else None
            if have != text:
                print(f"DIFF  {name}.json")
                bad += 1
            else:
                print(f"same  {name}.json")
        else:
            open(path, "w").write(text)
            print(f"wrote {name}.json ({len(text)} bytes)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
