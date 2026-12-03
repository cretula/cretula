# -*- coding: utf-8 -*-
"""test_evidence_ref.py -- evidence_ref.py 的 unittest（標準函式庫）。

向量（vectors.json）由 `vectors_payload()` 產生，內容是固定輸入算出的
id 十六進位。向量是本參考實作的回歸鎖，不是 Rust 黃金向量。
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from dataclasses import replace

import ed25519_ref
import cretula_ref as V
from ed25519_ref import L, P, _BASE_POINT, _scalar_mult

import evidence_ref as E

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_PATH = os.path.join(HERE, "evidence_vectors.json")

# ---------------------------------------------------------------------------
# 測試用固定資料
# ---------------------------------------------------------------------------
PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
PUB2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
H1 = bytes.fromhex("01" * 32)
H2 = bytes.fromhex("02" * 32)
H3 = bytes.fromhex("03" * 32)
SESS = bytes.fromhex("ab" * 32)
SIG64 = bytes.fromhex("5a" * 64)
TIME = 1764288000000


def version_claim(**kw):
    base = dict(
        kind="source_check",
        subject=E.VersionSubject("language", "en", H1),
        actor="author-a",
        valid_ms=TIME,
        body=(("result", "ok"), ("source", "example.org")),
        session=SESS,
    )
    base.update(kw)
    return E.Claim(**base)


def key_claim(**kw):
    base = dict(
        kind="source_check",
        subject=E.KeySubject("source", "https://example.org/a"),
        actor="author-b",
        valid_ms=TIME,
        body=(("result", "ok"),),
        session=SESS,
    )
    base.update(kw)
    return E.Claim(**base)


def batch_subject_claim(**kw):
    base = dict(
        kind="audit_batch_invalid",
        subject=E.BatchSubject(H2),
        actor="reviewer-a",
        valid_ms=TIME,
        body=(("result", "fail"),),
        session=SESS,
    )
    base.update(kw)
    return E.Claim(**base)


def retract_claim(target: E.Claim):
    cid = E.claim_id(target)
    return E.Claim(
        kind="retract",
        subject=E.ClaimSubject(cid),
        actor="author-a",
        valid_ms=TIME + 1,
        body=(("reason", "duplicate"),),
        session=SESS,
        supersedes=cid,
    )


def purge_claim(**kw):
    base = dict(
        kind="purge",
        subject=E.ChangeSubject(H3),
        actor="owner",
        valid_ms=TIME,
        body=(
            ("reason", "user_request"),
            ("targets", [["language", "en", H1], ["language", "fr", H2]]),
        ),
        session=SESS,
    )
    base.update(kw)
    return E.Claim(**base)


def confirm_claim(**kw):
    base = dict(
        kind="confirm",
        subject=E.ChangeSubject(H3),
        actor="owner",
        valid_ms=TIME,
        body=(("expires_ms", TIME + 86400000),),
        session=SESS,
    )
    base.update(kw)
    return E.Claim(**base)


def void_claim(**kw):
    base = dict(
        kind="void",
        subject=E.KeySubject("void", "claim:" + "ab" * 32),
        actor="owner",
        valid_ms=TIME,
        body=(),
        session=SESS,
    )
    base.update(kw)
    return E.Claim(**base)


def rsa_public_key(**kw):
    modulus = bytearray(b"\x80" + b"\x00" * 510 + b"\x01")
    if kw.get("even"):
        modulus[-1] = 0
    return (
        b"\x00\x00\x00\x07ssh-rsa"
        + (4).to_bytes(4, "big")
        + b"\x01\x00\x00\x01"
        + (512).to_bytes(4, "big")
        + bytes(modulus)
    )


def batch_sample():
    items = [("_claims", "c1", H1), ("_claims", "c2", H2)]
    claims = [E.claim_id(version_claim()), E.claim_id(key_claim())]
    sessions = [SESS, H3]
    return items, claims, sessions


def snapshot_state():
    return E.SealState(H1, ((0, H1), (4, H2)))


def seal_batch():
    return E.Seal(
        scope=E.SCOPE_BATCH,
        root=E.batch_root(*batch_sample()),
        chain="main",
        seq=7,
        actor="maintainer",
        time_ms=TIME,
        alg=E.ALG_ED25519,
        public_key=PUB,
        signature=SIG64,
        prev=H1,
    )


def seal_snapshot():
    st = snapshot_state()
    return E.Seal(
        scope=E.SCOPE_SNAPSHOT,
        root=E.state_hash(st),
        chain="main",
        seq=8,
        actor="maintainer",
        time_ms=TIME,
        alg=E.ALG_ED25519,
        public_key=PUB,
        signature=SIG64,
        state=st,
        prev=H2,
    )


def seal_release():
    return E.Seal(
        scope=E.SCOPE_RELEASE,
        root=H3,
        chain="release",
        seq=1,
        actor="release",
        time_ms=TIME,
        alg=E.ALG_ED25519,
        public_key=PUB,
        signature=SIG64,
        prev=H1,
    )


def seal_carry():
    return E.Seal(
        scope=E.SCOPE_CARRY,
        root=H2,
        chain="anchor",
        seq=0,
        actor="owner",
        time_ms=TIME,
        alg=E.ALG_ED25519,
        public_key=PUB,
        signature=SIG64,
    )


def anchor_sample():
    return E.Anchor(
        seq=1,
        prev=H3,
        owner_keys=(PUB,),
        maintainer_keys=(PUB2,),
        release_keys=(PUB,),
        revoked=(
            E.Revocation(PUB2, "retired"),
            E.Revocation(PUB, "compromised", 3),
        ),
        carry_over="0" * 40,
        sigs=(E.SshSig(PUB2, bytes.fromhex("aa" * 64)),),
    )


def anchor_genesis():
    return E.Anchor(seq=0, prev=None, owner_keys=(PUB,), carry_over=None)


def grant_sample():
    return E.Grant(actor="owner", kind="work_order", issued_ms=TIME, expires_ms=None)


def suspend_sample():
    return E.SuspendNotice(session=SESS, by="owner", reason="policy")


def freeze_sample():
    return E.FreezeNotice(chain="main", root=H1, seq=9, time_ms=TIME, actor="owner")


# ---------------------------------------------------------------------------
# 測試用 Ed25519 簽章（只給測試；ed25519_ref 本身只驗不簽）
# 用 RFC 8032 §5.1.6 的定義與 ed25519_ref 的點運算組出簽章。
# ---------------------------------------------------------------------------
def _encode_point(pt) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    x = (x * zi) % P
    y = (y * zi) % P
    raw = bytearray(y.to_bytes(32, "little"))
    raw[31] |= (x & 1) << 7
    return bytes(raw)


def sign(seed: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _encode_point(_scalar_mult(a, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % L
    r_enc = _encode_point(_scalar_mult(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % L
    s = (r + k * a) % L
    return r_enc + s.to_bytes(32, "little")


SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


# ---------------------------------------------------------------------------
# 向量
# ---------------------------------------------------------------------------
def vectors_payload():
    c_version = version_claim()
    c_key = key_claim()
    c_batch = batch_subject_claim()
    c_retract = retract_claim(c_version)
    c_purge = purge_claim()
    c_confirm = confirm_claim()
    sb = seal_batch()
    ss = seal_snapshot()
    sr = seal_release()
    sc = seal_carry()
    an = anchor_sample()
    ge = anchor_genesis()
    return {
        "note": (
            "evidence_ref.py 的回歸向量（本參考實作算出，非 Rust 黃金向量）；"
            "值為小寫十六進位。輸入定義見 test_evidence_ref.py 的 vectors_payload()。"
        ),
        "claim_id": {
            "version_subject": E.claim_id(c_version).hex(),
            "key_subject": E.claim_id(c_key).hex(),
            "batch_subject": E.claim_id(c_batch).hex(),
            "retract": E.claim_id(c_retract).hex(),
            "purge": E.claim_id(c_purge).hex(),
            "confirm": E.claim_id(c_confirm).hex(),
        },
        "batch_root": {"sample": E.batch_root(*batch_sample()).hex()},
        "state_hash": {"snapshot": E.state_hash(snapshot_state()).hex()},
        "seal_id": {
            "batch": E.seal_id(sb).hex(),
            "snapshot": E.seal_id(ss).hex(),
            "release": E.seal_id(sr).hex(),
            "carry": E.seal_id(sc).hex(),
        },
        "anchor_id": {"sample": E.anchor_id(an).hex(), "genesis": E.anchor_id(ge).hex()},
        "signing_message_sha256": {
            "claim": hashlib.sha256(E.claim_signing_message(c_version)).hexdigest(),
            "seal_batch": hashlib.sha256(E.seal_signing_message(sb)).hexdigest(),
            "grant": hashlib.sha256(E.grant_signing_message(grant_sample())).hexdigest(),
            "suspend": hashlib.sha256(E.suspend_signing_message(suspend_sample())).hexdigest(),
            "freeze": hashlib.sha256(E.freeze_signing_message(freeze_sample())).hexdigest(),
        },
    }


def load_vectors():
    with open(VECTORS_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector1(self):
        msg = b""
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(ed25519_ref.verify(PUB, msg, sig))

    def test_reference_signer_matches_rfc8032(self):
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(sign(SEED, b""), sig)
        self.assertTrue(ed25519_ref.verify(PUB, b"", sig))


class TestClaimId(unittest.TestCase):
    def test_vectors_match_file(self):
        got = vectors_payload()
        self.assertEqual(load_vectors(), got)

    def test_version_subject_vector(self):
        v = load_vectors()
        self.assertEqual(E.claim_id(version_claim()).hex(), v["claim_id"]["version_subject"])

    def test_key_subject_vector(self):
        v = load_vectors()
        self.assertEqual(E.claim_id(key_claim()).hex(), v["claim_id"]["key_subject"])

    def test_batch_subject_vector(self):
        v = load_vectors()
        self.assertEqual(E.claim_id(batch_subject_claim()).hex(), v["claim_id"]["batch_subject"])

    def test_retract_vector(self):
        v = load_vectors()
        self.assertEqual(
            E.claim_id(retract_claim(version_claim())).hex(), v["claim_id"]["retract"]
        )

    def test_purge_vector(self):
        v = load_vectors()
        self.assertEqual(E.claim_id(purge_claim()).hex(), v["claim_id"]["purge"])

    def test_confirm_vector(self):
        v = load_vectors()
        self.assertEqual(E.claim_id(confirm_claim()).hex(), v["claim_id"]["confirm"])

    def test_kind_changes_id(self):
        self.assertNotEqual(
            E.claim_id(version_claim()), E.claim_id(version_claim(kind="audit"))
        )

    def test_actor_changes_id(self):
        self.assertNotEqual(
            E.claim_id(version_claim()), E.claim_id(version_claim(actor="author-b"))
        )

    def test_valid_ms_changes_id(self):
        self.assertNotEqual(
            E.claim_id(version_claim()), E.claim_id(version_claim(valid_ms=TIME + 1))
        )

    def test_session_changes_id(self):
        self.assertNotEqual(
            E.claim_id(version_claim()), E.claim_id(version_claim(session=H2))
        )

    def test_supersedes_changes_id(self):
        self.assertNotEqual(
            E.claim_id(version_claim()),
            E.claim_id(version_claim(supersedes=H3)),
        )

    def test_body_changes_id(self):
        self.assertNotEqual(
            E.claim_id(version_claim()),
            E.claim_id(version_claim(body=(("result", "dead"),))),
        )

    def test_domain_separated(self):
        c = version_claim()
        self.assertNotEqual(E.claim_id(c), V.sha256(E.claim_ce(c)))

    def test_subject_forms_distinct(self):
        claims = [
            version_claim(subject=E.VersionSubject("language", "en", H1)),
            key_claim(subject=E.KeySubject("source", "https://example.org/a")),
            version_claim(subject=E.ClaimSubject(E.claim_id(version_claim()))),
            version_claim(subject=E.BatchSubject(H2)),
            version_claim(subject=E.ChangeSubject(H3)),
        ]
        ids = {E.claim_id(c) for c in claims}
        self.assertEqual(len(ids), 5)

    def test_body_order_required(self):
        c = version_claim(body=(("source", "example.org"), ("result", "ok")))
        with self.assertRaises(V.CretulaError):
            E.claim_id(c)

    def test_normalize_body_sorts(self):
        got = E.normalize_body([("source", "a"), ("kind", "b"), ("result", "c")])
        self.assertEqual([n for n, _ in got], ["kind", "result", "source"])

    def test_normalize_body_rejects_duplicates(self):
        with self.assertRaises(V.CretulaError):
            E.normalize_body([("a", 1), ("a", 2)])

    def test_claim_id_is_32_bytes_and_not_zero(self):
        cid = E.claim_id(version_claim())
        self.assertEqual(len(cid), 32)
        self.assertNotEqual(cid, V.ZERO32)


class TestClaimMalformed(unittest.TestCase):
    def test_valid_claims(self):
        for c in (
            version_claim(),
            key_claim(),
            batch_subject_claim(),
            retract_claim(version_claim()),
            purge_claim(),
            confirm_claim(),
            void_claim(),
        ):
            self.assertIsNone(E.claim_malformed(c), c.kind)

    def test_bad_kind(self):
        self.assertEqual(E.claim_malformed(version_claim(kind="Source")), "kind")
        self.assertEqual(E.claim_malformed(version_claim(kind="")), "kind")

    def test_bad_body_field_name(self):
        self.assertEqual(
            E.claim_malformed(version_claim(body=(("Result", "ok"),))), "body_field_name"
        )
        self.assertEqual(
            E.claim_malformed(version_claim(body=(("1a", "ok"),))), "body_field_name"
        )

    def test_body_order(self):
        c = version_claim(body=(("source", "a"), ("result", "b")))
        self.assertEqual(E.claim_malformed(c), "body_order")

    def test_body_count(self):
        body = tuple(("f%02d" % i, 1) for i in range(33))
        self.assertEqual(E.claim_malformed(version_claim(body=body)), "body_count")

    def test_bytes_too_long(self):
        c = version_claim(body=(("blob", b"\x00" * 65),))
        self.assertEqual(E.claim_malformed(c), "body_value")

    def test_bad_code_string(self):
        c = version_claim(body=(("result", "OK"),))
        self.assertEqual(E.claim_malformed(c), "body_value")
        c2 = version_claim(body=(("result", "ok "),))
        self.assertEqual(E.claim_malformed(c2), "body_value")

    def test_nested_list(self):
        c = version_claim(body=(("result", [["ok"]]),))
        self.assertEqual(E.claim_malformed(c), "body_value")

    def test_list_too_long(self):
        c = version_claim(body=(("result", ["ok"] * 257),))
        self.assertEqual(E.claim_malformed(c), "body_value")

    def test_unattributed_actor(self):
        self.assertEqual(E.claim_malformed(version_claim(actor="unattributed")), "actor")

    def test_valid_ms_zero(self):
        self.assertEqual(E.claim_malformed(version_claim(valid_ms=0)), "valid_ms")
        self.assertEqual(E.claim_malformed(version_claim(valid_ms=-1)), "valid_ms")

    def test_zero_session(self):
        self.assertEqual(E.claim_malformed(version_claim(session=V.ZERO32)), "zero_hash")

    def test_zero_subject_hash(self):
        c = version_claim(subject=E.VersionSubject("language", "en", V.ZERO32))
        self.assertEqual(E.claim_malformed(c), "zero_hash")

    def test_key_subject_rules(self):
        bad = [
            E.KeySubject("source", ""),
            E.KeySubject("source", "a\x00b"),
            E.KeySubject("source", "a" * 513),
            E.KeySubject("Source", "a"),
        ]
        for s in bad:
            self.assertIsNotNone(E.claim_malformed(version_claim(subject=s)))

    def test_retract_shape_and_target(self):
        c = retract_claim(version_claim())
        self.assertIsNone(E.claim_malformed(c))
        self.assertEqual(E.retract_target(c), E.claim_id(version_claim()))
        bad = replace(c, supersedes=H3)
        self.assertEqual(E.claim_malformed(bad), "retract_shape")
        self.assertIsNone(E.retract_target(bad))

    def test_purge_shape_and_targets(self):
        c = purge_claim()
        self.assertIsNone(E.claim_malformed(c))
        self.assertEqual(len(E.purge_targets(c)), 2)
        self.assertEqual(E.claim_malformed(purge_claim(actor="maintainer")), "purge_shape")

    def test_purge_targets_must_ascend(self):
        body = (
            ("reason", "user_request"),
            ("targets", [["language", "fr", H2], ["language", "en", H1]]),
        )
        self.assertEqual(E.claim_malformed(purge_claim(body=body)), "purge_shape")

    def test_purge_targets_bounds(self):
        one = [["language", "en", H1]]
        self.assertIsNone(E.claim_malformed(purge_claim(body=(("reason", "r"), ("targets", one)))))
        too_many = [["t", "id%d" % i, H1] for i in range(4097)]
        body = (("reason", "r"), ("targets", too_many))
        self.assertEqual(E.claim_malformed(purge_claim(body=body)), "purge_shape")

    def test_void_shape_and_target(self):
        c = void_claim()
        self.assertIsNone(E.claim_malformed(c))
        self.assertEqual(E.void_target(c), ("claim", bytes.fromhex("ab" * 32)))
        bad = void_claim(subject=E.KeySubject("void", "claim:xyz"))
        self.assertEqual(E.claim_malformed(bad), "void_shape")
        bad2 = void_claim(actor="maintainer")
        self.assertEqual(E.claim_malformed(bad2), "void_shape")

    def test_confirm_expires(self):
        self.assertIsNone(E.claim_malformed(confirm_claim(body=())))
        self.assertIsNone(E.claim_malformed(confirm_claim()))
        for bad in (
            (("expires_ms", None),),
            (("expires_ms", 0),),
            (("expires_ms", -1),),
            (("expires_ms", True),),
            (("expires_ms", "1"),),
        ):
            self.assertEqual(E.claim_malformed(confirm_claim(body=bad)), "expires", bad)

    def test_confirm_usable_at(self):
        c = confirm_claim()
        exp = TIME + 86400000
        self.assertFalse(E.confirm_usable_at(c, exp))
        self.assertTrue(E.confirm_usable_at(c, exp - 1))
        self.assertTrue(E.confirm_usable_at(confirm_claim(body=()), 10 ** 15))

    def test_automation_kind(self):
        self.assertEqual(
            E.claim_malformed(version_claim(actor="automation")), "automation_kind"
        )
        self.assertIsNone(
            E.claim_malformed(confirm_claim(actor="automation")),
        )

    def test_rsa_actor_scope(self):
        rsa = rsa_public_key()
        self.assertEqual(len(rsa), 535)
        sig = E.SshSig(rsa, bytes(512))
        self.assertEqual(
            E.signed_claim_malformed(version_claim(actor="author-a"), sig), "malformed"
        )
        self.assertIsNone(E.signed_claim_malformed(version_claim(actor="owner"), sig))

    def test_claim_size_limit(self):
        body = tuple(
            ("f%02d" % i, [b"\x00" * 64] * 256) for i in range(32)
        )
        self.assertEqual(E.claim_malformed(version_claim(body=body)), "limit")

    def test_signed_claim_with_ed25519(self):
        sig = E.SshSig(PUB, SIG64)
        self.assertIsNone(E.signed_claim_malformed(version_claim(), sig))
        self.assertIsNone(E.signed_claim_malformed(version_claim(), None))
        bad = E.SshSig(PUB, bytes(10))
        self.assertEqual(E.signed_claim_malformed(version_claim(), bad), "invalid")


class TestBatch(unittest.TestCase):
    def test_leaves_are_domain_separated(self):
        leaves = {
            E.batch_item_leaf("_claims", "c1", H1),
            E.batch_claim_leaf(H1),
            E.batch_session_leaf(H1),
        }
        self.assertEqual(len(leaves), 3)

    def test_empty_root_is_zero(self):
        self.assertEqual(E.batch_root([], [], []), V.ZERO32)

    def test_root_vector(self):
        v = load_vectors()
        self.assertEqual(E.batch_root(*batch_sample()).hex(), v["batch_root"]["sample"])

    def test_root_changes_with_items(self):
        items, claims, sessions = batch_sample()
        a = E.batch_root(items, claims, sessions)
        b = E.batch_root(items[:1], claims, sessions)
        self.assertNotEqual(a, b)

    def test_proof_for_every_index(self):
        items, claims, sessions = batch_sample()
        root = E.batch_root(items, claims, sessions)
        total = len(items) + len(claims) + len(sessions)
        for i in range(total):
            proof = E.BatchProof.prove(items, claims, sessions, i, "maintainer")
            self.assertTrue(proof.verify(root, expected_actor="maintainer"), i)
            self.assertTrue(proof.verify(root, expected_lengths=(2, 2, 2)), i)

    def test_proof_tampered_path_fails(self):
        items, claims, sessions = batch_sample()
        root = E.batch_root(items, claims, sessions)
        proof = E.BatchProof.prove(items, claims, sessions, 0, "maintainer")
        bad = list(proof.path)
        bad[0] = bytes([bad[0][0] ^ 1]) + bad[0][1:]
        self.assertFalse(replace(proof, path=tuple(bad)).verify(root))

    def test_proof_wrong_root_fails(self):
        items, claims, sessions = batch_sample()
        proof = E.BatchProof.prove(items, claims, sessions, 1, "maintainer")
        self.assertFalse(proof.verify(H1))

    def test_proof_actor_binding(self):
        items, claims, sessions = batch_sample()
        root = E.batch_root(items, claims, sessions)
        proof = E.BatchProof.prove(items, claims, sessions, 0, "maintainer")
        self.assertFalse(proof.verify(root, expected_actor="someone-else"))

    def test_proof_kind_must_match_index(self):
        items, claims, sessions = batch_sample()
        root = E.batch_root(items, claims, sessions)
        proof = E.BatchProof.prove(items, claims, sessions, 0, "maintainer")
        self.assertFalse(replace(proof, kind="claim", leaf=H1).verify(root))
        self.assertFalse(replace(proof, kind="session", leaf=H1).verify(root))

    def test_proof_expected_lengths(self):
        items, claims, sessions = batch_sample()
        root = E.batch_root(items, claims, sessions)
        proof = E.BatchProof.prove(items, claims, sessions, 4, "maintainer")
        self.assertTrue(proof.verify(root))
        self.assertFalse(proof.verify(root, expected_lengths=(3, 2, 2)))

    def test_proof_encode_decode(self):
        items, claims, sessions = batch_sample()
        root = E.batch_root(items, claims, sessions)
        for i in range(len(items) + len(claims) + len(sessions)):
            proof = E.BatchProof.prove(items, claims, sessions, i, "maintainer")
            back = E.BatchProof.decode(proof.encode())
            self.assertEqual(back, proof)
            self.assertTrue(back.verify(root, expected_actor="maintainer"))

    def test_proof_decode_rejects_trailing_bytes(self):
        proof = E.BatchProof.prove(*batch_sample(), 0, "maintainer")
        with self.assertRaises(V.CretulaError):
            E.BatchProof.decode(proof.encode() + b"\x00")

    def test_merkle_path_matches_root_for_sizes(self):
        for n in range(1, 18):
            leaves = [V.sha256(bytes([i, n])) for i in range(n)]
            root = V.merkle_list(leaves)
            for i in range(n):
                path = E.merkle_path(leaves, i)
                self.assertEqual(E.merkle_root_from_path(i, n, leaves[i], path), root)
                self.assertTrue(E.verify_inclusion(leaves[i], i, n, path, root))

    def test_merkle_rejects_out_of_range(self):
        leaves = [V.sha256(b"a"), V.sha256(b"b")]
        with self.assertRaises(V.CretulaError):
            E.merkle_path(leaves, 2)
        self.assertIsNone(E.merkle_root_from_path(2, 2, leaves[0], [leaves[1]]))


class TestSeal(unittest.TestCase):
    def test_state_hash_vector(self):
        v = load_vectors()
        self.assertEqual(E.state_hash(snapshot_state()).hex(), v["state_hash"]["snapshot"])

    def test_state_hash_requires_ascending_levels(self):
        with self.assertRaises(V.CretulaError):
            E.state_hash(E.SealState(H1, ((4, H1), (0, H2))))
        with self.assertRaises(V.CretulaError):
            E.state_hash(E.SealState(H1, ((0, H1), (0, H2))))
        with self.assertRaises(V.CretulaError):
            E.state_hash(E.SealState(H1, ((256, H1),)))

    def test_seal_id_vectors(self):
        v = load_vectors()["seal_id"]
        self.assertEqual(E.seal_id(seal_batch()).hex(), v["batch"])
        self.assertEqual(E.seal_id(seal_snapshot()).hex(), v["snapshot"])
        self.assertEqual(E.seal_id(seal_release()).hex(), v["release"])
        self.assertEqual(E.seal_id(seal_carry()).hex(), v["carry"])

    def test_seal_id_includes_signature(self):
        s = seal_batch()
        self.assertNotEqual(E.seal_id(s), E.seal_id(replace(s, signature=bytes(64))))

    def test_signing_message_excludes_signature(self):
        s = seal_batch()
        msg = E.seal_signing_message(s)
        self.assertTrue(msg.startswith(E.DOM_SEAL))
        self.assertEqual(msg, E.seal_signing_message(replace(s, signature=bytes(64))))
        self.assertNotEqual(msg, E.DOM_SEAL + E.seal_ce(s))

    def test_seal_check_accepts_all_scopes(self):
        for s in (seal_batch(), seal_snapshot(), seal_release(), seal_carry()):
            self.assertIsNone(E.seal_check(s), s.scope)

    def test_snapshot_requires_state(self):
        s = replace(seal_snapshot(), state=None)
        self.assertEqual(E.seal_check(s), "bad-scope")

    def test_non_snapshot_forbids_state(self):
        s = replace(seal_batch(), state=snapshot_state())
        self.assertEqual(E.seal_check(s), "bad-scope")

    def test_snapshot_root_must_match_state(self):
        s = replace(seal_snapshot(), root=H3)
        self.assertEqual(E.seal_check(s), "bad-scope")

    def test_bad_scope(self):
        self.assertEqual(E.seal_check(replace(seal_batch(), scope="shard")), "bad-scope")

    def test_prev_seq_consistency(self):
        self.assertEqual(E.seal_check(replace(seal_batch(), seq=0)), "invalid")
        self.assertEqual(E.seal_check(replace(seal_carry(), prev=H1)), "invalid")
        self.assertEqual(E.seal_check(replace(seal_batch(), prev=V.ZERO32)), "invalid")

    def test_alg_must_match_key(self):
        self.assertEqual(E.seal_check(replace(seal_batch(), alg=E.ALG_RSA)), "invalid")

    def test_zero_public_key(self):
        self.assertEqual(
            E.seal_check(replace(seal_batch(), public_key=V.ZERO32)), "invalid"
        )

    def test_rsa_seal_shape(self):
        rsa = rsa_public_key()
        s = replace(
            seal_batch(), alg=E.ALG_RSA, public_key=rsa, signature=bytes(512)
        )
        self.assertIsNone(E.seal_check(s))
        self.assertEqual(
            E.seal_check(replace(s, public_key=rsa_public_key(even=True))), "invalid"
        )

    def test_seal_size_limit(self):
        levels = tuple((i, H1) for i in range(255))
        st = E.SealState(H1, levels)
        s = replace(seal_snapshot(), state=st, root=E.state_hash(st))
        self.assertEqual(E.seal_check(s), "limit")

    def test_seal_signature_roundtrip(self):
        s = replace(seal_batch(), signature=bytes(64))
        sig = sign(SEED, E.seal_signing_message(s))
        signed = replace(s, signature=sig)
        self.assertTrue(E.verify_seal_signature(signed))
        self.assertFalse(E.verify_seal_signature(replace(signed, signature=bytes(64))))
        self.assertFalse(E.verify_seal_signature(replace(signed, actor="other")))

    def test_rsa_signature_not_verified(self):
        rsa = rsa_public_key()
        s = replace(seal_batch(), alg=E.ALG_RSA, public_key=rsa, signature=bytes(512))
        self.assertFalse(E.verify_seal_signature(s))


class TestAnchor(unittest.TestCase):
    def test_anchor_id_vectors(self):
        v = load_vectors()["anchor_id"]
        self.assertEqual(E.anchor_id(anchor_sample()).hex(), v["sample"])
        self.assertEqual(E.anchor_id(anchor_genesis()).hex(), v["genesis"])

    def test_anchor_fields_change_id(self):
        base = anchor_sample()
        self.assertNotEqual(E.anchor_id(base), E.anchor_id(replace(base, seq=2, prev=H2)))
        self.assertNotEqual(E.anchor_id(base), E.anchor_id(replace(base, carry_over=None)))
        self.assertNotEqual(
            E.anchor_id(base), E.anchor_id(replace(base, revoked=()))
        )
        self.assertNotEqual(
            E.anchor_id(base),
            E.anchor_id(replace(base, owner_keys=(PUB, PUB2))),
        )

    def test_anchor_id_includes_sigs(self):
        base = anchor_sample()
        other = replace(base, sigs=())
        self.assertNotEqual(E.anchor_id(base), E.anchor_id(other))

    def test_anchor_check_ok(self):
        self.assertIsNone(E.anchor_check(anchor_sample()))
        self.assertIsNone(E.anchor_check(anchor_genesis()))

    def test_anchor_seq_prev(self):
        self.assertEqual(
            E.anchor_check(replace(anchor_genesis(), prev=H1)), "invalid"
        )
        self.assertEqual(
            E.anchor_check(replace(anchor_sample(), prev=None)), "invalid"
        )

    def test_anchor_needs_owner(self):
        self.assertEqual(
            E.anchor_check(replace(anchor_genesis(), owner_keys=())), "invalid"
        )

    def test_carry_over_format(self):
        self.assertIsNone(
            E.anchor_check(replace(anchor_genesis(), carry_over="a" * 64))
        )
        self.assertEqual(
            E.anchor_check(replace(anchor_genesis(), carry_over="a" * 39)), "invalid"
        )
        self.assertEqual(
            E.anchor_check(replace(anchor_genesis(), carry_over="A" * 40)), "invalid"
        )

    def test_revocation_encoding(self):
        base = anchor_genesis()
        self.assertIsNone(
            E.anchor_check(
                replace(base, revoked=(E.Revocation(PUB2, "compromised", 5),))
            )
        )
        self.assertEqual(
            E.anchor_check(
                replace(base, revoked=(E.Revocation(PUB2, "retired", 5),))
            ),
            "invalid",
        )
        self.assertEqual(
            E.anchor_check(
                replace(base, revoked=(E.Revocation(PUB2, "compro", None),))
            ),
            "invalid",
        )

    def test_anchor_size_limit(self):
        keys = [V.sha256(bytes([i % 256, i // 256])) for i in range(1100)]
        self.assertEqual(
            E.anchor_check(replace(anchor_genesis(), owner_keys=tuple(keys))), "limit"
        )


class TestSigningMessages(unittest.TestCase):
    def test_claim_signature_message_is_claim_id(self):
        c = version_claim()
        self.assertEqual(E.claim_signing_message(c), E.claim_id(c))
        self.assertEqual(E.claim_signing_message(E.claim_id(c)), E.claim_id(c))

    def test_vectors(self):
        v = load_vectors()["signing_message_sha256"]
        self.assertEqual(
            hashlib.sha256(E.claim_signing_message(version_claim())).hexdigest(),
            v["claim"],
        )
        self.assertEqual(
            hashlib.sha256(E.seal_signing_message(seal_batch())).hexdigest(),
            v["seal_batch"],
        )
        self.assertEqual(
            hashlib.sha256(E.grant_signing_message(grant_sample())).hexdigest(),
            v["grant"],
        )
        self.assertEqual(
            hashlib.sha256(E.suspend_signing_message(suspend_sample())).hexdigest(),
            v["suspend"],
        )
        self.assertEqual(
            hashlib.sha256(E.freeze_signing_message(freeze_sample())).hexdigest(),
            v["freeze"],
        )

    def test_domains_differ(self):
        msgs = [
            E.grant_signing_message(grant_sample()),
            E.suspend_signing_message(suspend_sample()),
            E.freeze_signing_message(freeze_sample()),
        ]
        self.assertEqual(len({m[:20] for m in msgs}), 3)

    def test_grant_verify(self):
        g = grant_sample()
        sig = sign(SEED, E.grant_signing_message(g))
        self.assertTrue(E.verify_grant_signature(g, PUB, sig))
        self.assertFalse(
            E.verify_grant_signature(replace(g, actor="other"), PUB, sig)
        )

    def test_suspend_verify(self):
        s = suspend_sample()
        sig = sign(SEED, E.suspend_signing_message(s))
        self.assertTrue(E.verify_suspend_signature(s, PUB, sig))
        self.assertFalse(
            E.verify_suspend_signature(replace(s, reason="other"), PUB, sig)
        )

    def test_freeze_verify(self):
        f = freeze_sample()
        sig = sign(SEED, E.freeze_signing_message(f))
        self.assertTrue(E.verify_freeze_signature(f, PUB, sig))
        self.assertFalse(
            E.verify_freeze_signature(replace(f, seq=10), PUB, sig)
        )

    def test_claim_signature_roundtrip(self):
        c = version_claim()
        sig = sign(SEED, E.claim_signing_message(c))
        self.assertTrue(E.verify_claim_signature(c, PUB, sig))
        self.assertFalse(
            E.verify_claim_signature(version_claim(actor="author-b"), PUB, sig)
        )
        self.assertFalse(E.verify_claim_signature(c, PUB2, sig))
        self.assertFalse(E.verify_claim_signature(c, PUB, sig[:-1]))


class TestVectorsFile(unittest.TestCase):
    def test_vectors_file_exists_and_matches(self):
        self.assertTrue(os.path.exists(VECTORS_PATH))
        self.assertEqual(load_vectors(), vectors_payload())

    def test_vectors_are_hex(self):
        data = load_vectors()
        for group in ("claim_id", "batch_root", "state_hash", "seal_id", "anchor_id"):
            for value in data[group].values():
                self.assertEqual(len(value), 64, (group, value))
                int(value, 16)


class TestN95Registry(unittest.TestCase):
    """表外鑰長與 alg 字串必拒；代號 1、2 仍可。"""

    def test_registered_slots_still_pass(self):
        self.assertEqual(E.registry_slot(PUB), (1, 64, E.ALG_ED25519))
        rsa = rsa_public_key()
        self.assertEqual(len(rsa), 535)
        self.assertEqual(E.registry_slot(rsa), (2, 512, E.ALG_RSA))
        self.assertIsNone(E.seal_check(seal_batch()))
        self.assertIsNone(
            E.seal_check(
                replace(
                    seal_batch(),
                    alg=E.ALG_RSA,
                    public_key=rsa,
                    signature=bytes(512),
                )
            )
        )
        self.assertIsNone(E.anchor_check(anchor_genesis()))

    def test_outside_key_lengths_refused(self):
        for n in E.OUTSIDE_KEY_LENS:
            key = b"\x80" * n
            self.assertIsNone(E.registry_slot(key), n)
            self.assertEqual(
                E.seal_check(replace(seal_batch(), public_key=key)),
                "invalid",
                n,
            )
            self.assertEqual(
                E.anchor_check(replace(anchor_genesis(), owner_keys=(key,))),
                "invalid",
                n,
            )
            self.assertEqual(
                E.anchor_check(
                    replace(anchor_genesis(), sigs=(E.SshSig(key, bytes(64)),))
                ),
                "invalid",
                n,
            )

    def test_outside_alg_strings_refused(self):
        for alg in E.OUTSIDE_ALGS:
            self.assertEqual(
                E.seal_check(replace(seal_batch(), alg=alg)),
                "invalid",
                alg,
            )
            self.assertNotIn(alg, (E.ALG_ED25519, E.ALG_RSA))


if __name__ == "__main__":
    unittest.main(verbosity=2)
