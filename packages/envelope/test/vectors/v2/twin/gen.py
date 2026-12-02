"""Generates (or checks) the frozen Liro v2 test vectors from the independent Python implementation.

  python3 -I gen.py            write ../<topic>.json
  python3 -I gen.py --check    regenerate in memory and fail on any byte difference with the committed files

The TypeScript tests consume these files; the twin is the generator, so the TypeScript implementation is the one
under test. Topics here are the ones SPEC-ENVELOPE-V2 has frozen; member entries, leaves, links, roster, manifest and
LIROPACK are added after gate G1.
"""
import hashlib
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
    fi = spec.sidecar_schedule(dek, ctx, 3, 0)
    cases.append(case("sidecar-schedule-file-index", "file index: okm = KMAC256(DEK, bodyCtx||3||0, 312 bits, liro/v2/sidecar)",
                      {"dek": hx(dek), "bodyCtx": hx(ctx), "kind": 3, "index": 0}, {k: hx(v) for k, v in fi.items()}))
    rk = spec.seeded("kmac/rk", 32)
    rs = spec.roster_schedule(rk, ctx)
    cases.append(case("roster-schedule", "roster: okm = KMAC256(RK, bodyCtx||1||0, 312 bits, liro/v2/roster); keyed by RK, not the DEK",
                      {"rk": hx(rk), "bodyCtx": hx(ctx)},
                      {**{k: hx(v) for k, v in rs.items()}, "rosterKeyCommit": hx(spec.roster_key_commit(rk, ctx)),
                       "sameAsDekKeyed": rs["okm"] == spec.roster_schedule(dek, ctx)["okm"]}))
    for name, custom in (("tag", b"liro/v2/tag"), ("link-kek", b"liro/v2/link-kek"), ("link-fetch", b"liro/v2/link-fetch"),
                         ("link-nonce", b"liro/v2/link-nonce"), ("member-fetch", b"liro/v2/member-fetch")):
        k, x = spec.seeded(f"kmac/{name}/key", 32), spec.seeded(f"kmac/{name}/msg", 48)
        n = 16 if name == "tag" else 12 if name == "link-nonce" else 32
        cases.append(case(f"derive-{name}", f"KMAC256 with customisation {custom.decode()}",
                          {"key": hx(k), "msg": hx(x), "outLen": n, "custom": custom.decode()},
                          {"out": hx(keccak.kmac256(k, x, n, custom))}))
    dek, cid = spec.seeded("kmac/member-fetch/dek", 32), spec.seeded("kmac/member-fetch/contentId", 16)
    cases.append(case("member-fetch-token", "member fetch token = KMAC256(DEK, contentId, 256 bits, liro/v2/member-fetch)",
                      {"dek": hx(dek), "contentId": hx(cid)}, {"token": hx(keccak.kmac256(dek, cid, 32, b"liro/v2/member-fetch"))}))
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


def topic_manifest():
    S = spec.seeded
    ACC = "qor1" + "q" * 38

    def build(name, privacy, epoch, with_links):
        n_members = 4 if privacy == 1 else 2
        member_leaves = [spec.member_leaf(1 if i < 2 else 3, spec.member_commit(S(f"mf/{name}/s{i}", 16), f"qor1m{i}", S(f"mf/{name}/k{i}", 32), S(f"mf/{name}/c{i}", 32)), 0, S(f"mf/{name}/a{i}", 20))
                         for i in range(n_members)]
        links = []
        if with_links:
            for i, mode in enumerate((1, 2)):
                lid = S(f"mf/{name}/lid{i}", 16)
                links.append({"linkId": lid, "mode": mode, "expiresAt": 0, "wrap": S(f"mf/{name}/w{i}", 48),
                              **({"argon2": {"mKiB": 65536, "t": 3, "p": 1, "salt": S(f"mf/{name}/as{i}", 16)}} if mode != 1 else {})})
            links.sort(key=lambda l: l["linkId"])
        link_leaves = [spec.member_leaf(2, spec.link_commit(l["linkId"], S(f"mf/{name}/ft", 32)), 0) for l in links]
        extra = [spec.member_leaf(3, spec.dummy_commit(S(f"mf/{name}/d{i}", 32)), 0) for i in range(8)]
        leaves = spec.pad_leaves(member_leaves + link_leaves, extra)
        members = [{"tag": S(f"mf/{name}/t{i}", 16), "entry": S(f"mf/{name}/e{i}", 1872)} for i in range(n_members)]
        if privacy == 0:
            for i, mem in enumerate(members):
                mem["open"] = {"address": f"qor1m{i}", "keyHash": S(f"mf/{name}/k{i}", 32), "salt": S(f"mf/{name}/s{i}", 16),
                               "cardHash": S(f"mf/{name}/c{i}", 32), "expiresAt": 0}
        return {
            "chainId": "qorechain-diana", "evmChainId": 9800, "contract": S(f"mf/{name}/contract", 20), "roomId": S(f"mf/{name}/room", 32),
            "docIdField": bytes(32) if epoch == 0 else S(f"mf/{name}/docid", 32), "docNonce": S(f"mf/{name}/nonce", 16),
            "appId": "liro", "purpose": "dataroom/doc", "epoch": epoch, "prevManifestHash": bytes(32) if epoch == 0 else S(f"mf/{name}/prev", 32),
            "privacyMode": privacy, "signer": {"kind": 1, "account": ACC}, "memberRoot": spec.committed_root(leaves), "bucket": n_members,
            "leaves": leaves, "members": members, "links": links,
            "body": {"contentId": S(f"mf/{name}/content", 16), "bodyAuthor": S(f"mf/{name}/author", 32), "salt": S(f"mf/{name}/bsalt", 16),
                     "chunkSize": 1 << 20, "chunkCount": 3, "sizePadded": 2_500_000, "root": S(f"mf/{name}/root", 32),
                     "indexHash": S(f"mf/{name}/index", 32), "uris": ["liro+https://gw.example/b/" + "a" * 26]},
            "sidecars": [],
            "roster": {"kind": 2 if privacy == 1 else 1, "sizePadded": 500, "root": S(f"mf/{name}/rroot", 32), "uris": []},
            "rosterRoot": S(f"mf/{name}/rosterroot", 32), "rosterKeyCommit": S(f"mf/{name}/rk", 32) if privacy == 1 else bytes(32),
            "bodyCommit": S(f"mf/{name}/commit", 32),
        }

    def jsonable(m):
        def conv(v):
            if isinstance(v, bytes):
                return hx(v)
            if isinstance(v, dict):
                return {k: conv(x) for k, x in v.items()}
            if isinstance(v, list):
                return [conv(x) for x in v]
            return v
        return conv(m)

    cases = []
    for name, privacy, epoch, links in (("hidden-epoch0", 1, 0, False), ("hidden-epoch1-links", 1, 1, True), ("open-epoch0", 0, 0, True)):
        m = build(name, privacy, epoch, links)
        mb = spec.manifest_bytes(m)
        cases.append(case(name, "canonical manifest bytes, the anchor hash and the bytes the signature covers",
                          {"manifest": jsonable(m)},
                          {"manifestBytes": hx(mb), "manifestHash": hx(spec.H("liro/v2/manifest-hash", mb)),
                           "signedBytes": hx(spec.str_("liro/v2/manifest-sig") + mb)}))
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


THUMB_CLASSES = (16 * 1024, 64 * 1024, 256 * 1024)
INDEX_CLASSES = (4096, 16384, 65536, 262144, 1 << 20, 4 << 20)
CHUNK = 1 << 20


def thumb_plain(fmt, w, h, img):
    n = 10 + len(img)
    cls = next(c for c in THUMB_CLASSES if c >= n)
    return bytes([1, fmt]) + w.to_bytes(2, "big") + h.to_bytes(2, "big") + len(img).to_bytes(4, "big") + img + bytes(cls - n)


def topic_thumb():
    cases = []
    for k, (fmt, w, h, n) in enumerate([(1, 320, 200, 1), (2, 512, 512, 16374), (3, 1, 1, 16375), (1, 480, 270, 65526), (2, 100, 100, 65527), (3, 512, 300, 262134)]):
        img = spec.seeded(f"thumb/{k}", n)
        p = thumb_plain(fmt, w, h, img)
        cases.append(case(f"plain-{k}", "preview plaintext: version, format, width, height, length, image, zero padding to its class",
                          {"format": fmt, "width": w, "height": h, "imageLen": n, "imageSeed": f"thumb/{k}"},
                          {"length": len(p), "head": hx(p[:10]), "sha256": hashlib.sha256(p).hexdigest()}))
    for size in (16384 + 16, 65536 + 16, 262144 + 16, 16384, 16400 + 1, 0, 5000):
        cases.append(case(f"thumb-size-{size}", "isThumbSize(ciphertext size)", {"size": size}, {"valid": size in [c + 16 for c in THUMB_CLASSES]}))
    for c in INDEX_CLASSES:
        sz = c + 16 * ((c + CHUNK - 1) // CHUNK)
        cases.append(case(f"index-size-{c}", "isPaddedSize('index', ciphertext size of the class)", {"size": sz}, {"valid": True}))
    for size in (0, 4096, 4096 + 17, 5000, (4 << 20) + 16):
        cases.append(case(f"index-size-bad-{size}", "isPaddedSize('index', size) is false off the classes", {"size": size}, {"valid": False}))
    return cases


def topic_receipt():
    cases = []
    room, doc, content = spec.seeded("receipt/room", 32), spec.seeded("receipt/doc", 32), spec.seeded("receipt/content", 16)
    card = spec.seeded("receipt/card", 32)
    body = spec.receipt_body(room, doc, content, 2, 1_800_000_123, card)
    sig = bytes((i * 31 + 7) & 0xFF for i in range(spec.MLDSA87_SIG))  # a stand-in: encoding and hashing do not look inside
    signed = spec.receipt_signed(body, sig)
    cases.append(case("body", "LIRO-RECEIPT/1 body: str(tag) roomId docId contentId u8(kind) u64(ts) deviceCardHash",
                      {"roomId": hx(room), "docId": hx(doc), "contentId": hx(content), "kind": 2, "ts": 1_800_000_123, "deviceCardHash": hx(card)},
                      {"body": hx(body), "length": len(body)}))
    cases.append(case("signed", "signed receipt = bytes(body) bytes(signature 4627)",
                      {"body": hx(body), "signatureSha256": hashlib.sha256(sig).hexdigest(), "signatureSeed": "i*31+7 mod 256"},
                      {"length": len(signed), "sha256": hashlib.sha256(signed).hexdigest(), "head": hx(signed[:40])}))
    cases.append(case("leaf", "leaf = keccak256(0x00 || 'liro/v2/receipt-leaf' || signed receipt)",
                      {"signedSha256": hashlib.sha256(signed).hexdigest(), "signedLength": len(signed)}, {"leaf": hx(spec.receipt_leaf(signed))}))
    for kind in (3, 0):
        cases.append(case(f"body-kind-{kind}", "an unknown kind is refused", {"kind": kind}, reject="MALFORMED"))
    for n in (1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 17, 33):
        leaves = sorted(keccak.keccak256(b"receipt-test-leaf-" + str(i).encode()) for i in range(n))
        root = spec.receipt_root(leaves)
        paths = {}
        for i in sorted({0, n // 2, n - 1}):
            p = spec.receipt_path(leaves, i)
            assert spec.receipt_verify_path(leaves[i], i, n, p, root)
            paths[str(i)] = [hx(x) for x in p]
        cases.append(case(f"tree-{n}", f"RFC 9162 tree over {n} sorted keccak leaves (node = keccak256(0x01 || l || r)); root = keccak256(u32 count || treeRoot)",
                          {"count": n, "leafSeedPrefix": "receipt-test-leaf-"}, {"leaves": [hx(x) for x in leaves], "root": hx(root), "treeRoot": hx(spec.receipt_tree_root(leaves)), "paths": paths}))
    leaves = sorted(keccak.keccak256(b"receipt-test-leaf-" + str(i).encode()) for i in range(5))
    path = spec.receipt_path(leaves, 3)
    cases.append(case("proof-bytes", "inclusion proof bytes: str(tag) bytes(signed) u32 index u32 count u8 depth path...",
                      {"signedSha256": hashlib.sha256(signed).hexdigest(), "index": 3, "count": 5, "path": [hx(x) for x in path]},
                      {"proof": hx(spec.receipt_proof(signed, 3, 5, path)), "pathLength": len(path)}))
    for count, index in ((1, 0), (2, 1), (5, 4), (7, 6), (8, 3), (65536, 65535)):
        n = 0
        fn, sn = index, count - 1
        while sn:
            if fn & 1 or fn == sn:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            fn >>= 1
            sn >>= 1
            n += 1
        cases.append(case(f"path-length-{count}-{index}", "number of hashes in the audit path of leaf index in count leaves", {"count": count, "index": index}, {"length": n}))
    return cases


def topic_voucher():
    cases = []
    vid, room = spec.seeded("voucher/id", 16), spec.seeded("voucher/room", 32)
    issuer = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt"  # a real canonical address (the diana demo owner)
    body = spec.voucher_body(vid, room, issuer, 2 << 30, 500, 1_800_000_000, 1_800_000_000 + 30 * 86400)
    sig = bytes((i * 17 + 3) & 0xFF for i in range(spec.MLDSA87_SIG))  # a stand-in: the layout does not look inside
    signed = spec.voucher_signed(body, sig)
    cases.append(case("body", "LIRO-VOUCHER/1 body: str(tag) voucherId roomId str(issuer) u64 maxBytes u32 maxOps u64 issuedAt u64 expiresAt",
                      {"voucherId": hx(vid), "roomId": hx(room), "issuer": issuer, "maxBytes": 2 << 30, "maxOps": 500, "issuedAt": 1_800_000_000, "expiresAt": 1_800_000_000 + 30 * 86400},
                      {"body": hx(body), "length": len(body)}))
    cases.append(case("signed", "voucher = bytes(body) bytes(signature 4627)",
                      {"body": hx(body), "signatureSeed": "i*17+3 mod 256"},
                      {"length": len(signed), "sha256": hashlib.sha256(signed).hexdigest(), "head": hx(signed[:40])}))
    for name, kw, why in (
        ("max-bytes-zero", {"maxBytes": 0}, "a voucher pays for at least one byte"),
        ("max-ops-zero", {"maxOps": 0}, "a voucher pays for at least one operation"),
        ("expires-before-issue", {"expiresAt": 1_799_999_999}, "a voucher expires after it is issued"),
        ("lifetime-too-long", {"expiresAt": 1_800_000_000 + 367 * 86400}, "a voucher lasts at most 366 days"),
        ("lifetime-exactly-366", {"expiresAt": 1_800_000_000 + 366 * 86400}, "366 days is allowed"),
    ):
        cases.append(case(f"limit-{name}", why, kw, reject=None if name == "lifetime-exactly-366" else "MALFORMED", expected={"accepted": True} if name == "lifetime-exactly-366" else None))
    return cases


def topic_dir_email():
    cases = []
    eh = spec.seeded("diremail/hash", 32)
    account = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt"  # a real canonical address (the diana demo owner)
    body = spec.dir_email_body(eh, account, "qorechain-diana", 1_800_000_000, 1_800_000_000 + 7 * 86400)
    sig = bytes((i * 13 + 5) & 0xFF for i in range(spec.MLDSA87_SIG))  # a stand-in: the layout does not look inside
    signed = spec.voucher_signed(body, sig)  # bytes(body) bytes(signature): the same framing
    cases.append(case("body", "LIRO-DIREMAIL/1 body: str(tag) emailHash32 str(account) str(chainId) u64 issuedAt u64 expiresAt",
                      {"emailHash": hx(eh), "account": account, "chainId": "qorechain-diana", "issuedAt": 1_800_000_000, "expiresAt": 1_800_000_000 + 7 * 86400},
                      {"body": hx(body), "length": len(body)}))
    cases.append(case("signed", "consent = bytes(body) bytes(signature 4627)",
                      {"body": hx(body), "signatureSeed": "i*13+5 mod 256"},
                      {"length": len(signed), "sha256": hashlib.sha256(signed).hexdigest(), "head": hx(signed[:40])}))
    for name, kw, ok in (("expires-before-issue", {"expiresAt": 1_799_999_999}, False),
                         ("lifetime-too-long", {"expiresAt": 1_800_000_000 + 31 * 86400}, False),
                         ("lifetime-exactly-30", {"expiresAt": 1_800_000_000 + 30 * 86400}, True)):
        cases.append(case(f"limit-{name}", "the lifetime rule", kw, reject=None if ok else "MALFORMED", expected={"accepted": True} if ok else None))
    return cases


def topic_chat():
    """Room chat names, the message frame, the relay request message and the safety number (PLAN-CHAT)."""
    cases = []
    contract, room, doc = spec.seeded("chat/contract", 20), spec.seeded("chat/room", 32), spec.seeded("chat/doc", 32)
    for name, d in (("room", b""), ("document", doc)):
        gid = spec.H("liro/v2/chat-group", b"qorechain-diana", spec.u64(9800), contract, room, d)
        cases.append(case(f"group-id-{name}", "H(liro/v2/chat-group, chainId, u64 evmChainId, contract, roomId, docId or empty)",
                          {"chainId": "qorechain-diana", "evmChainId": 9800, "contract": hx(contract), "roomId": hx(room), "docId": hx(d)},
                          {"groupId": hx(gid)}))
    ex = spec.seeded("chat/exporter", 32)
    for epoch in (0, 7):
        secret = keccak.kmac256(ex, spec.u64(epoch), 32, b"liro/v2/chat-mailbox")
        cases.append(case(f"mailbox-epoch-{epoch}", "secret = KMAC256(exporter, u64 epoch, 256, liro/v2/chat-mailbox); id = SHA-256(secret)",
                          {"exporter": hx(ex), "epoch": epoch}, {"secret": hx(secret), "mailboxId": hx(hashlib.sha256(secret).digest())}))
    sent = 1_800_000_000
    frame = spec.str_("LIRO-CHAT/1") + spec.u8(1) + spec.u8(1) + spec.u64(sent) + spec.bytes_("hello".encode())
    framed = spec.bytes_(frame)
    padded = framed + bytes(max(1024, spec.padme(len(framed))) - len(framed))
    cases.append(case("frame-text", "bytes(str(tag) u8 version u8 kind u64 sentAt bytes(body)) then zeros to max(1024, Padme size)",
                      {"sentAt": sent, "text": "hello"}, {"padded": hx(padded)}))
    ref = spec.seeded("chat/ref-contract", 20) + room + doc + spec.u64(3) + spec.seeded("chat/manifest", 32)
    frame = spec.str_("LIRO-CHAT/1") + spec.u8(1) + spec.u8(2) + spec.u64(sent) + spec.bytes_(ref)
    framed = spec.bytes_(frame)
    padded = framed + bytes(max(1024, spec.padme(len(framed))) - len(framed))
    cases.append(case("frame-doc-ref", "a document reference: contract20 roomId32 docId32 u64 epoch manifestHash32",
                      {"sentAt": sent, "contract": hx(spec.seeded("chat/ref-contract", 20)), "roomId": hx(room), "docId": hx(doc), "epoch": 3,
                       "manifestHash": hx(spec.seeded("chat/manifest", 32))}, {"padded": hx(padded)}))
    device, nonce, body = spec.seeded("chat/device", 16), spec.seeded("chat/nonce", 16), b'{"account":"qor1x"}'
    msg = (spec.str_("liro/v2/chat-request") + spec.str_("LIRO-CHATREQ/1") + spec.u8(2) + spec.u64(9800) + spec.str_("https://relay.example")
           + device + spec.seeded("chat/card-hash", 32) + spec.u64(sent) + nonce + hashlib.sha256(body).digest())
    cases.append(case("request-take-packages", "Writer{str(domain) str(tag) u8 op u64 chainId str(relay) deviceId16 cardHash32 u64 ts nonce16 SHA-256(body)}",
                      {"op": "takePackages", "chainId": 9800, "relay": "https://relay.example", "deviceId": hx(device), "cardHash": hx(spec.seeded("chat/card-hash", 32)), "ts": sent,
                       "nonce": hx(nonce), "body": hx(body)}, {"message": hx(msg)}))
    members = [("qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt", spec.seeded("chat/key-a", 2592)),
               ("qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94", spec.seeded("chat/key-b", 2592))]
    entries = sorted(spec.str_(a) + hashlib.sha3_256(k).digest() for a, k in members)
    digest = keccak.shake256(spec.str_("liro/v2/chat-safety") + spec.u32(len(entries)) + b"".join(entries), 60)
    number = " ".join(str(int.from_bytes(digest[i:i + 5], "big") % 100_000).zfill(5) for i in range(0, 60, 5))
    cases.append(case("safety-number", "SHAKE256(str(domain) u32 n || sorted(str(account) SHA3-256(key)), 60 bytes) as 12 groups of 5 digits",
                      {"members": [{"account": a, "keySeed": "chat/key-" + s} for (a, _), s in zip(members, "ab")]}, {"number": number}))
    return cases


TOPICS = {
    "kmac": topic_kmac, "ids": topic_ids, "leaves": topic_leaves, "links": topic_links, "roster": topic_roster, "manifest": topic_manifest, "padme": topic_padme, "stream": topic_stream,
    "chunk-tree": topic_chunk_tree, "argon2id": topic_argon2id, "thumb": topic_thumb, "receipt": topic_receipt, "voucher": topic_voucher, "dir-email": topic_dir_email, "chat": topic_chat,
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
