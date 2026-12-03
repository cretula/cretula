#!/usr/bin/env python3
"""Independent reference for the evidence formats (development vectors).

Recomputes, without the Rust code, the golden values that
tests/e4_evidence.rs and tests/e4_chain.rs assert: claim ids and signed
messages, batch leaves, roots and an inclusion path, seal messages and ids,
anchor statement ids (three-statement chain), the trust view
id, and Ed25519 signatures made from fixed test seeds (RFC 8032 reference
arithmetic). The seeds are test only: 32 copies of one byte.

Usage: python3 e4_evidence_ref.py [DIR]
Prints NAME=value lines. With DIR, also writes an allowed_signers file, a
message, and the armored SSH signature rebuilt from (key, signature), for
`ssh-keygen -Y verify -f DIR/allowed -I test -n cretula -s DIR/sig < DIR/msg`.
Python 3.8 or later; standard library only.
"""

import base64
import hashlib
import os
import sys

import names

# ---------------------------------------------------------------- CE


class M(tuple):
    """A CE map: a tuple of (key, value) pairs in stored order."""


def leb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def ce(v):
    if v is None:
        return b"\x00"
    if v is False:
        return b"\x01"
    if v is True:
        return b"\x02"
    if isinstance(v, int):
        z = v * 2 if v >= 0 else -v * 2 - 1
        return b"\x03" + leb(z)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return b"\x05" + leb(len(b)) + b
    if isinstance(v, (bytes, bytearray)):
        return b"\x06" + leb(len(v)) + bytes(v)
    if isinstance(v, M):
        out = b"\x08" + leb(len(v))
        for k, x in v:
            kb = k.encode("utf-8")
            out += leb(len(kb)) + kb + ce(x)
        return out
    if isinstance(v, list):
        out = b"\x07" + leb(len(v))
        for x in v:
            out += ce(x)
        return out
    raise TypeError(type(v))


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def merkle(leaves):
    if not leaves:
        return bytes(32)
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return H(names.DOM_MERKLE, merkle(leaves[:k]), merkle(leaves[k:]))


def merkle_path(i, leaves):
    if len(leaves) <= 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if i < k:
        return merkle_path(i, leaves[:k]) + [merkle(leaves[k:])]
    return merkle_path(i - k, leaves[k:]) + [merkle(leaves[:k])]


# ---------------------------------------------------------------- Ed25519 (RFC 8032 section 6)

P = 2 ** 255 - 19
Q = 2 ** 252 + 27742317777372353535851937790883648493


def inv(x):
    return pow(x, P - 2, P)


D = -121665 * inv(121666) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def padd(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    DD = 2 * a[2] * b[2] % P
    E, F, G, HH = B - A, DD - C, DD + C, B + A
    return (E * F, G * HH, F * G, E * HH)


def pmul(s, pt):
    r = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            r = padd(r, pt)
        pt = padd(pt, pt)
        s >>= 1
    return r


def recover_x(y, sign):
    x2 = (y * y - 1) * inv(D * y * y + 1)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x & 1) != sign:
        x = P - x
    return x


GY = 4 * inv(5) % P
GX = recover_x(GY, 0)
G = (GX, GY, 1, GX * GY % P)


def compress(pt):
    zi = inv(pt[2])
    x, y = pt[0] * zi % P, pt[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public(seed):
    return compress(pmul(expand(seed)[0], G))


def sign(seed, msg):
    a, prefix = expand(seed)
    pk = compress(pmul(a, G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % Q
    rs = compress(pmul(r, G))
    k = int.from_bytes(hashlib.sha512(rs + pk + msg).digest(), "little") % Q
    return rs + ((r + k * a) % Q).to_bytes(32, "little")


def sstr(b):
    return len(b).to_bytes(4, "big") + b


NS = names.NS


def sshsig_sign(seed, msg):
    data = names.SSHSIG_MAGIC + sstr(NS) + sstr(b"") + sstr(b"sha512") + sstr(hashlib.sha512(msg).digest())
    return sign(seed, data)


def sshsig_blob(pk, sig):
    key = sstr(b"ssh-ed25519") + sstr(pk)
    sg = sstr(b"ssh-ed25519") + sstr(sig)
    return names.SSHSIG_MAGIC + (1).to_bytes(4, "big") + sstr(key) + sstr(NS) + sstr(b"") + sstr(b"sha512") + sstr(sg)


def armor(blob):
    b = base64.b64encode(blob).decode()
    lines = [b[i:i + 70] for i in range(0, len(b), 70)]
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines) + "\n-----END SSH SIGNATURE-----\n"


# ---------------------------------------------------------------- formats


def seed(n):
    return bytes([n]) * 32


def fill(n):
    return bytes([n]) * 32


def subject(s):
    return list(s)


def claim_list(kind, subj, actor, valid_ms, body, session, supersedes):
    return [kind, subject(subj), actor, valid_ms, M(body), session, supersedes]


def claim_id(c):
    return H(names.DOM_CLAIM, ce(c))


def claim_msg(cid):
    return names.DOM_CLAIM_SIG + cid


def leaf(kind, content):
    return H(names.DOM_BATCH_LEAF, bytes([kind]), content)


def item_content(t, i, h):
    tb, ib = t.encode(), i.encode()
    return leb(len(tb)) + tb + leb(len(ib)) + ib + h


def batch(actor, items, claims, sessions):
    items = sorted(items, key=lambda x: item_content(*x))
    claims, sessions = sorted(claims), sorted(sessions)
    leaves = [leaf(1, item_content(*x)) for x in items] + [leaf(2, c) for c in claims] + [leaf(3, s) for s in sessions]
    ab = actor.encode()
    head = leb(len(ab)) + ab + leb(len(items)) + leb(len(claims)) + leb(len(sessions))
    return H(names.DOM_BATCH, head, merkle(leaves)), leaves


def state_hash(db_root, levels):
    out = db_root + leb(len(levels))
    for lv, r in levels:
        out += bytes([lv]) + r
    return H(names.DOM_STATE, out)


def seal_fields(scope, root, state, chain, prev, seqn, actor, time_ms, pk):
    st = None
    if state is not None:
        st = M([("db_root", state[0]), ("level_roots", [[lv, r] for lv, r in state[1]])])
    alg = "sshsig-ed25519" if len(pk) == 32 else "sshsig-rsa-sha2-512"
    return [("scope", scope), ("root", root), ("state", st), ("chain", chain), ("prev", prev), ("seq", seqn),
            ("actor", actor), ("time_ms", time_ms), ("alg", alg), ("public_key", pk)]


RSA_PREFIX = bytes([0, 0, 0, 7]) + b"ssh-rsa" + bytes([0, 0, 0, 3, 1, 0, 1, 0, 0, 2, 1, 0])


def rsa_key(i):
    """A format-only RSA-4096 key (test only; no signing secret exists)."""
    return RSA_PREFIX + bytes([0xC0 + i]) + bytes([i]) * 510 + b"\x01"


def seal_raw(sig, *args):
    f = seal_fields(*args)
    return H(names.DOM_SEAL_ID, ce(M(f + [("signature", sig)])))


def anchor_body(seqn, prev, owners, maints, rels, autos, revoked, floor, withdrawn):
    """Statement fields without sigs; key lists sorted by bytes."""
    return [("seq", seqn), ("prev", prev), ("owner_keys", sorted(owners)), ("maintainer_keys", sorted(maints)),
            ("release_keys", sorted(rels)), ("automation_keys", sorted(autos)),
            ("revoked", [M([("key", k), ("role", r), ("kind", kd), ("cut", c)]) for k, r, kd, c in revoked]),
            ("release_floor", floor), ("withdrawn", [[s, i] for s, i in sorted(withdrawn)])]


def anchor_raw(sigs, *args):
    body = anchor_body(*args)
    full = body + [("sigs", [M([("key", k), ("sig", g)]) for k, g in sorted(sigs)])]
    return H(names.DOM_ANCHOR_ID, ce(M(full)))


def view_id(anchor_id, actors_root):
    return H(names.DOM_TRUST_VIEW, anchor_id, actors_root)


def seal(sd, *args):
    f = seal_fields(*args)
    msg = names.DOM_SEAL + ce(M(f))
    sig = sshsig_sign(sd, msg)
    sid = H(names.DOM_SEAL_ID, ce(M(f + [("signature", sig)])))
    return msg, sig, sid


def anchor(sd_list, *args):
    body = anchor_body(*args)
    msg = names.DOM_ANCHOR + ce(M(body))
    sigs = sorted([(public(s), sshsig_sign(s, msg)) for s in sd_list])
    full = body + [("sigs", [M([("key", k), ("sig", g)]) for k, g in sigs])]
    return msg, H(names.DOM_ANCHOR_ID, ce(M(full)))


def out(name, v):
    print(name + "=" + (v.hex() if isinstance(v, (bytes, bytearray)) else str(v)))


def main():
    A, OWN, REL, MNT, REL2 = seed(0x11), seed(0x22), seed(0x33), seed(0x44), seed(0x55)
    for n, s in [("PK_A", A), ("PK_OWNER", OWN), ("PK_RELEASE", REL), ("PK_MAINT", MNT), ("PK_RELEASE2", REL2)]:
        out(n, public(s))
    # RFC 8032 test 1, to check this file's arithmetic.
    out("RFC1_SIG", sign(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), b""))

    sess = fill(0xAB)
    c1 = claim_list("audit", ["version", "place", "tw-001", fill(0xC1)], "author", 1700000000000,
                    [("result", "pass"), ("spec", fill(0x5A))], sess, None)
    out("C1_CE", ce(c1))
    id1 = claim_id(c1)
    out("C1_ID", id1)
    out("C1_MSG", claim_msg(id1))
    sig1 = sshsig_sign(A, claim_msg(id1))
    out("C1_SIG", sig1)
    blob1 = sshsig_blob(public(A), sig1)
    out("C1_BLOB_B64", base64.b64encode(blob1).decode())

    c2 = claim_list("source_check", ["key", "source", "https://example.org/a"], "author", 1700000000001,
                    [("result", "ok"), ("tries", [1, 2, None, True])], sess, None)
    out("C2_ID", claim_id(c2))
    c3 = claim_list("finding_close", ["claim", id1], "reviewer", 1700000000002, [], fill(0xAC), None)
    out("C3_ID", claim_id(c3))
    c4 = claim_list("audit_batch_invalid", ["batch", fill(0xB0)], "maintainer", 1700000000003,
                    [("why", "sample-fail")], fill(0xAD), None)
    out("C4_ID", claim_id(c4))
    c5 = claim_list("confirm", ["change", fill(0xCD)], "owner", 1700000000004,
                    [("expires_ms", 1700086400000), ("level", "high")], fill(0xAE), None)
    out("C5_ID", claim_id(c5))
    c5n = claim_list("confirm", ["change", fill(0xCD)], "owner", 1700000000004,
                     [("level", "high")], fill(0xAE), None)
    out("C5N_ID", claim_id(c5n))
    out("FREEZE_MSG", names.DOM_FREEZE_SIG + ce(["ops-halt", (7).to_bytes(8, "big")]))
    out("GRANT_MSG", names.DOM_GRANT_SIG + fill(0x0F))
    out("SUSPEND_MSG", names.DOM_SUSPEND_SIG + fill(0x0F))
    c6 = claim_list("retract", ["claim", id1], "author", 1700000000005, [("reason", "wrong-source")], sess, id1)
    out("C6_ID", claim_id(c6))
    c7 = claim_list("purge", ["change", fill(0xEE)], "owner", 1700000000006,
                    [("reason", "personal-data"), ("targets", [["place", "tw-001", fill(0xD1)],
                                                                ["place", "tw-002", fill(0xD2)]])],
                    fill(0xAF), None)
    out("C7_ID", claim_id(c7))
    c8 = claim_list("void", ["key", "void", "claim:" + id1.hex()], "owner", 1700000000007,
                    [("reason", "forged-signature")], fill(0xB1), None)
    out("C8_ID", claim_id(c8))

    id2 = claim_id(c2)
    root, leaves = batch("author", [("place", "tw-002", fill(0xD2)), ("place", "tw-001", fill(0xD1))],
                         [id2, id1], [sess])
    out("B1_ROOT", root)
    out("B1_LEAF0", leaves[0])
    out("B1_PATH2", b"".join(merkle_path(2, leaves)))
    for n in [1, 2, 3, 4, 5, 8, 9]:
        r, _ = batch("x", [], [fill(i + 1) for i in range(n)], [])
        out("BN_%d" % n, r)

    msg, sig, sid = seal(A, "batch", root, None, "", None, 0, "author", 1700000100000, public(A))
    out("S_BATCH_MSG_SHA256", H(msg))
    out("S_BATCH_SIG", sig)
    out("S_BATCH_ID", sid)
    st = (fill(0xE1), [(0, fill(0xE2)), (1, fill(0xE3))])
    sh = state_hash(*st)
    out("STATE_HASH", sh)
    _, _, sid = seal(MNT, "snapshot", sh, st, "", None, 0, "maintainer", 1700000200000, public(MNT))
    out("S_SNAP_ID", sid)
    pack = b"datadesk test pack bytes"
    out("PACK_ROOT", H(pack))
    _, _, rel1 = seal(REL, "release", H(pack), None, "release", None, 1, "release", 1700000300000, public(REL))
    out("S_REL1_ID", rel1)
    pack2 = b"datadesk test pack bytes 2"
    _, _, sid = seal(REL, "release", H(pack2), None, "release", rel1, 2, "release", 1700000400000, public(REL))
    out("S_REL2_ID", sid)
    croot, _ = batch("owner", [("_claims", id1.hex(), fill(0xF1))], [], [])
    out("CARRY_ROOT", croot)
    _, _, sid = seal(OWN, "carry", croot, None, "", None, 0, "owner", 1700000500000, public(OWN))
    out("S_CARRY_ID", sid)

    _, a0 = anchor([OWN], 0, None, [public(OWN)], [public(MNT)], [public(REL)], [], [], 0, [])
    out("ANCHOR0_ID", a0)
    _, a1 = anchor([OWN], 1, a0, [public(OWN)], [public(MNT)], [public(REL2)], [],
                   [(public(REL), "release", "retired", [1, rel1])], 0, [])
    out("ANCHOR1_ID", a1)

    # RSA-4096 shapes (format only: dummy moduli and signatures).
    out("RSA_SEAL_ID", seal_raw(bytes([0x5A]) * 512, "release", H(pack), None, "release", None, 1, "release",
                                1700000600000, rsa_key(1)))
    out("RSA_ANCHOR_ID", anchor_raw([(rsa_key(1), bytes([0x5B]) * 512), (rsa_key(2), bytes([0x5C]) * 512)], 0, None,
                                    [rsa_key(1), rsa_key(2)], [public(MNT)], [rsa_key(3), rsa_key(4)], [], [], 0, []))

    # The anchor chain of tests/e4_chain.rs (Ed25519, real signatures).
    OWN2, AUTO, AUTO2 = seed(0x66), seed(0x77), seed(0x88)
    _, ch0 = anchor([OWN], 0, None, [public(OWN)], [public(MNT)], [public(REL)], [public(AUTO)], [], 0, [])
    out("CH0_ID", ch0)
    rev1 = [(public(REL), "release", "retired", [1, rel1])]
    _, ch1 = anchor([OWN, OWN2], 1, ch0, [public(OWN), public(OWN2)], [public(MNT)], [public(REL2)], [public(AUTO)],
                    rev1, 0, [])
    out("CH1_ID", ch1)
    rev2 = rev1 + [(public(AUTO), "automation", "compromised", None)]
    _, ch2 = anchor([OWN2], 2, ch1, [public(OWN), public(OWN2)], [public(MNT)], [public(REL2)], [public(AUTO2)],
                    rev2, 1, [(2, fill(0x9A))])
    out("CH2_ID", ch2)
    out("VIEW_ID", view_id(ch2, fill(0x77)))
    # Full anchor shape: 2 RSA owners, 2 RSA maintainers, 2 RSA release
    # keys, 1 Ed25519 automation key (format only).
    out("FULL_ANCHOR_ID", anchor_raw([(rsa_key(1), bytes([0x5B]) * 512), (rsa_key(2), bytes([0x5C]) * 512)], 0, None,
                                     [rsa_key(2), rsa_key(1)], [rsa_key(5), rsa_key(6)], [rsa_key(3), rsa_key(4)],
                                     [public(AUTO)], [(public(A), "owner", "retired", None)], 3,
                                     [(5, fill(0x9B)), (4, fill(0x9C))]))
    ed = sshsig_blob(public(A), sig1)
    out("RSA_BLOB_SHA256", H(names.SSHSIG_MAGIC + (1).to_bytes(4, "big") + sstr(rsa_key(1)) + sstr(NS) + sstr(b"")
                             + sstr(b"sha512") + sstr(sstr(b"rsa-sha2-512") + sstr(bytes([0x5A]) * 512))))
    assert len(ed) > 0

    if len(sys.argv) > 1:
        d = sys.argv[1]
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "allowed"), "w") as f:
            key = base64.b64encode(sstr(b"ssh-ed25519") + sstr(public(A))).decode()
            f.write('test namespaces="%s" ssh-ed25519 ' % names.NAME + key + "\n")
        with open(os.path.join(d, "msg"), "wb") as f:
            f.write(claim_msg(id1))
        with open(os.path.join(d, "sig"), "w") as f:
            f.write(armor(blob1))


if __name__ == "__main__":
    main()
