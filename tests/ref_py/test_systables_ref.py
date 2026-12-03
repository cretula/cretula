"""test_systables_ref.py -- systables_ref.py 的 unittest。

把 tests/e2f_systables.rs 中「能由 11A.1 / 3.3 規格算出」的案例翻成 Python：
系統表精確內容 id、合成 `unattributed` 標頭的固定欄位與推導 nonce、原因代碼。
只有 _adopts 的兩個 id 在 Rust 測試裡有字面黃金值；其餘 id 用測試檔內手寫的
CE 獨立重算（不呼叫 systables_ref 的 content_id／cretula_ref.ce_encode）。

執行：python -m unittest -v test_systables_ref
"""

import base64
import copy
import hashlib
import unittest

import names
import systables_ref as st
import cretula_ref as vr


# ---------------------------------------------------------------------------
# 手寫 CE／id（獨立於被測程式）
# ---------------------------------------------------------------------------
def leb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def zigzag(n: int) -> int:
    return n << 1 if n >= 0 else ((-n) << 1) - 1


def ce_int(n: int) -> bytes:
    return b"\x03" + leb(zigzag(n))


def ce_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return b"\x05" + leb(len(raw)) + raw


def ce_bytes(raw: bytes) -> bytes:
    return b"\x06" + leb(len(raw)) + raw


def ce_null() -> bytes:
    return b"\x00"


def ce_list(items) -> bytes:
    items = list(items)
    return b"\x07" + leb(len(items)) + b"".join(items)


def ce_map(pairs) -> bytes:
    out = bytearray(b"\x08" + leb(len(pairs)))
    for key, value in pairs:
        kb = key.encode("utf-8")
        out += leb(len(kb)) + kb + value
    return bytes(out)


def manual_id(domain: bytes, pairs) -> bytes:
    return hashlib.sha256(domain + ce_map(pairs)).digest()


def h(byte: int) -> bytes:
    return bytes([byte]) * 32


def nonces(seed: int):
    """Rust 測試的決定性 nonce 來源（只影響紀錄 hash，不影響 id）。"""
    state = seed << 32

    def make():
        nonlocal state
        state += 1
        return hashlib.sha256(state.to_bytes(8, "big")).digest()[:16]

    return make


def raw(table: str, rid: str, pairs):
    """用固定 nonce 造一筆紀錄（id 由呼叫端給）。"""
    n = nonces(99)
    fields = [vr.Field(name, n(), value) for name, value in pairs]
    return vr.Record(table, rid, fields)


def fields_of(record):
    return [(f.name, f.value) for f in record.fields]


def with_field(record, domain, at, value):
    """換掉第 at 個欄位，並用新的內容 id 造紀錄，讓只有值規則能拒絕它。"""
    pairs = fields_of(record)
    pairs[at] = (pairs[at][0], value)
    rid = manual_id(domain, [(k, vr.ce_encode(v)) for k, v in pairs]).hex()
    return raw(record.table, rid, pairs)


# ---------------------------------------------------------------------------
# 範例物件（照 e2f_systables.rs 的 sample／plain）
# ---------------------------------------------------------------------------
def sample() -> st.Session:
    return st.Session(
        actor="agent-a",
        parent=h(1),
        kind="migration",
        grant=h(2),
        instruction_ref="T-17",
        instruction_hash=h(3),
        tool="tool 1.0",
        proposal_hash=h(4),
        scope="table:note",
        touched=[("card", "1"), ("note", "a")],
        deletes=[st.Deletion("note", "b", "duplicate")],
        started_ms=1_700_000_000_000,
    )


def plain(actor: str) -> st.Session:
    return st.Session(
        actor=actor,
        parent=None,
        kind="work",
        grant=None,
        instruction_ref="ref-" + actor,
        instruction_hash=hashlib.sha256(actor.encode()).digest(),
        tool="test",
        proposal_hash=None,
        scope=None,
        touched=[],
        deletes=[],
        started_ms=1,
    )


def sample_session_pairs(s: st.Session):
    """手寫 sample 標頭的 id 欄位（CE 片段直接用上面的 builder）。"""
    return [
        ("actor", ce_str(s.actor)),
        ("parent", ce_bytes(s.parent)),
        ("kind", ce_str(s.kind)),
        ("grant", ce_bytes(s.grant)),
        ("instruction_ref", ce_str(s.instruction_ref)),
        ("instruction_hash", ce_bytes(s.instruction_hash)),
        ("tool", ce_str(s.tool)),
        ("proposal_hash", ce_bytes(s.proposal_hash)),
        ("scope", ce_str(s.scope)),
        ("touched", ce_list([ce_list([ce_str(t), ce_str(i)]) for t, i in s.touched])),
        (
            "deletes",
            ce_list([ce_list([ce_str(d.table), ce_str(d.id), ce_str(d.reason)]) for d in s.deletes]),
        ),
        ("started_ms", ce_int(s.started_ms)),
    ]


def adopt_write() -> st.Adopt:
    return st.Adopt(h(0x11), "write", "note", "a-1", "text", h(0x22), h(0x33), None, h(0x44))


def adopt_delete() -> st.Adopt:
    return st.Adopt(h(0x11), "delete", "note", "b", None, h(0x22), h(0x33), "duplicate", None)


def adopt_pairs(a: st.Adopt):
    return [
        ("from", ce_bytes(a.from_)),
        ("kind", ce_str(a.kind)),
        ("table", ce_str(a.table)),
        ("id", ce_str(a.record_id)),
        ("field", ce_null() if a.field is None else ce_str(a.field)),
        ("to", ce_bytes(a.to)),
        ("by", ce_bytes(a.by)),
        ("reason", ce_null() if a.reason is None else ce_str(a.reason)),
        ("supersedes", ce_null() if a.supersedes is None else ce_bytes(a.supersedes)),
    ]


def sig_blob() -> bytes:
    return base64.b64decode(
        b"U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgP20UWaKIduAFWyrcbvR2pCK2maJfOZShfqAYcpw7H4EAAAAHY3JldHVsYQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAjrhOJMilx+Dqar6oHd9E8Oysku+59hJ2m3AxOmzZgnDScWJ75YzJgX6/EEvBqe2UqCTlcNVxRJEWMgENCCwkB"
    )


def grant() -> st.Grant:
    return st.Grant(
        actor="agent-a",
        scope="table:note",
        tables=["card", "note"],
        limits={"insert": 50, "modify": 20, "delete": 3},
        max_level_touched=2,
        max_loss_weight=50,
        expires_ms=1_800_000_000_000,
        instruction_ref="T-17",
        instruction_hash=h(3),
        issued_by="maintainer-1",
        sigs=[sig_blob()],
    )


def grant_pairs(g: st.Grant):
    return [
        ("actor", ce_str(g.actor)),
        ("scope", ce_str(g.scope)),
        ("tables", ce_list([ce_str(t) for t in g.tables])),
        ("limits", ce_map([(k, ce_int(g.limits[k])) for k in ("insert", "modify", "delete")])),
        ("max_level_touched", ce_int(g.max_level_touched)),
        ("max_loss_weight", ce_int(g.max_loss_weight)),
        ("expires_ms", ce_int(g.expires_ms)),
        ("instruction_ref", ce_str(g.instruction_ref)),
        ("instruction_hash", ce_bytes(g.instruction_hash)),
        ("issued_by", ce_str(g.issued_by)),
    ]


# ---------------------------------------------------------------------------
# _sessions
# ---------------------------------------------------------------------------
class SessionHeaderTest(unittest.TestCase):
    def test_field_order_and_id_matches_manual_ce(self):
        s = sample()
        rec = s.to_record(nonces(1))
        self.assertEqual(
            [f.name for f in rec.fields],
            [
                "actor",
                "parent",
                "kind",
                "grant",
                "instruction_ref",
                "instruction_hash",
                "tool",
                "proposal_hash",
                "scope",
                "touched",
                "deletes",
                "started_ms",
            ],
        )
        self.assertEqual(rec.table, "_sessions")
        self.assertEqual(rec.id, s.id_hex())
        want = manual_id(names.DOM_SESSION, sample_session_pairs(s))
        self.assertEqual(s.id(), want, "id = SHA256(domain || CE(twelve fields))")

    def test_nonces_are_not_in_the_id(self):
        s = sample()
        r1 = s.to_record(nonces(1))
        r2 = s.to_record(nonces(2))
        self.assertEqual(r1.id, r2.id)
        self.assertNotEqual(r1.hash(), r2.hash())

    def test_absent_options_are_null_and_round_trip(self):
        p = plain("x")
        rec = p.to_record(nonces(3))
        self.assertIs(rec.fields[1].value, vr.NULL)   # parent
        self.assertIs(rec.fields[8].value, vr.NULL)   # scope
        self.assertEqual(st.Session.from_record(vr.parse_record_object(rec.encode())), p)

    def test_every_kind_round_trips(self):
        for i, kind in enumerate(("work", "migration", "revert", "maintenance")):
            s = st.Session(
                actor=sample().actor,
                parent=sample().parent,
                kind=kind,
                grant=sample().grant,
                instruction_ref=sample().instruction_ref,
                instruction_hash=sample().instruction_hash,
                tool=sample().tool,
                proposal_hash=sample().proposal_hash,
                scope=sample().scope,
                touched=sample().touched,
                deletes=sample().deletes,
                started_ms=sample().started_ms,
            )
            rec = s.to_record(nonces(4 + i))
            self.assertEqual(st.Session.from_record(rec), s)

    def test_reason_for(self):
        s = sample()
        self.assertEqual(s.reason_for("note", "b"), "duplicate")
        self.assertIsNone(s.reason_for("note", "a"))

    def test_id_covers_every_field(self):
        base = sample()
        edits = [
            lambda s: setattr(s, "actor", "agent-b"),
            lambda s: setattr(s, "parent", None),
            lambda s: setattr(s, "kind", "work"),
            lambda s: setattr(s, "grant", None),
            lambda s: setattr(s, "instruction_ref", "T-18"),
            lambda s: setattr(s, "instruction_hash", h(5)),
            lambda s: setattr(s, "tool", "tool 1.1"),
            lambda s: setattr(s, "proposal_hash", None),
            lambda s: setattr(s, "scope", None),
            lambda s: s.touched.pop(),
            lambda s: setattr(s, "deletes", [st.Deletion("note", "b", "other")]),
            lambda s: setattr(s, "started_ms", s.started_ms + 1),
        ]
        ids = {base.id()}
        for i, edit in enumerate(edits):
            v = copy.deepcopy(base)
            edit(v)
            ids.add(v.id())
            rec = v.to_record(nonces(10 + i))
            self.assertEqual(st.Session.from_record(rec), v)
        self.assertEqual(len(ids), 13, "each of the twelve fields is in the id")

    def test_header_rules(self):
        bad = [
            ("empty actor", st.Session("", sample().parent, "migration", sample().grant, "T-17", h(3), "tool 1.0", h(4), "table:note", sample().touched, sample().deletes, 1_700_000_000_000)),
            ("zero instruction hash", st.Session("agent-a", h(1), "migration", h(2), "T-17", st.ZERO32, "tool 1.0", h(4), "table:note", sample().touched, sample().deletes, 1_700_000_000_000)),
            ("zero parent", st.Session("agent-a", st.ZERO32, "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", sample().touched, sample().deletes, 1_700_000_000_000)),
            ("zero grant", st.Session("agent-a", h(1), "migration", st.ZERO32, "T-17", h(3), "tool 1.0", h(4), "table:note", sample().touched, sample().deletes, 1_700_000_000_000)),
            ("zero proposal", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", st.ZERO32, "table:note", sample().touched, sample().deletes, 1_700_000_000_000)),
            ("start 0", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", sample().touched, sample().deletes, 0)),
            ("touched unsorted", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", [("note", "a"), ("card", "1")], sample().deletes, 1_700_000_000_000)),
            ("touched repeated", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", [("note", "a"), ("note", "a")], sample().deletes, 1_700_000_000_000)),
            ("touched empty table", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", [("", "a")], sample().deletes, 1_700_000_000_000)),
            ("touched NUL id", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", [("note", "a\0")], sample().deletes, 1_700_000_000_000)),
            ("deletes unsorted", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", sample().touched, [st.Deletion("note", "b", "x"), st.Deletion("note", "a", "y")], 1_700_000_000_000)),
            ("deletes repeated", st.Session("agent-a", h(1), "migration", h(2), "T-17", h(3), "tool 1.0", h(4), "table:note", sample().touched, [st.Deletion("note", "a", "x"), st.Deletion("note", "a", "y")], 1_700_000_000_000)),
        ]
        for what, v in bad:
            with self.subTest(what=what):
                with self.assertRaises(st.SystableError):
                    v.id()
                with self.assertRaises(st.SystableError):
                    v.to_record(nonces(1))

    def test_only_the_canonical_layout_is_accepted(self):
        good = sample().to_record(nonces(1))
        rid = good.id
        f = fields_of(good)

        swapped = list(f)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        extra = list(f) + [("note", vr.NULL)]
        missing = list(f[:-1])
        kind_int = list(f)
        kind_int[2] = ("kind", vr.Int(1))
        kind_other = list(f)
        kind_other[2] = ("kind", vr.Str("other"))
        short_hash = list(f)
        short_hash[5] = ("instruction_hash", vr.Bytes(b"\x03" * 31))
        bad_pair = list(f)
        bad_pair[9] = ("touched", vr.List([vr.List([vr.Str("note")])]))
        renamed = list(f)
        renamed[6] = ("tools", renamed[6][1])

        cases = [
            ("swapped", swapped),
            ("extra", extra),
            ("missing", missing),
            ("kind int", kind_int),
            ("kind other", kind_other),
            ("short hash", short_hash),
            ("bad pair", bad_pair),
            ("renamed", renamed),
        ]
        for what, pairs in cases:
            with self.subTest(what=what):
                with self.assertRaises(st.SystableError):
                    st.Session.from_record(raw("_sessions", rid, pairs))

        other_id = plain("y").id_hex()
        with self.assertRaises(st.SystableError):
            st.Session.from_record(raw("_sessions", other_id, f))
        with self.assertRaises(st.SystableError):
            st.Session.from_record(raw("_reverts", rid, f))
        edited = list(f)
        edited[0] = ("actor", vr.Str("agent-z"))
        with self.assertRaises(st.SystableError):
            st.Session.from_record(raw("_sessions", rid, edited))


# ---------------------------------------------------------------------------
# 合成 unattributed 標頭
# ---------------------------------------------------------------------------
class UnattributedTest(unittest.TestCase):
    def make(self):
        return st.Session.unattributed(
            [("note", "b"), ("card", "z"), ("note", "a"), ("note", "b")],
            [("note", "c"), ("card", "d")],
            42,
        )

    def test_fixed_fields_and_id(self):
        u = self.make()
        fixed_hash = hashlib.sha256(names.DOM_UNATTRIBUTED).digest()
        self.assertEqual(u.actor, "unattributed")
        self.assertIsNone(u.parent)
        self.assertEqual(u.kind, "work")
        self.assertIsNone(u.grant)
        self.assertEqual(u.instruction_ref, "git-replay")
        self.assertEqual(u.instruction_hash, fixed_hash)
        self.assertEqual(u.tool, "load_git")
        self.assertIsNone(u.proposal_hash)
        self.assertIsNone(u.scope)
        self.assertEqual(u.touched, [("card", "z"), ("note", "a"), ("note", "b")])
        self.assertEqual(
            u.deletes,
            [
                st.Deletion("card", "d", "undeclared"),
                st.Deletion("note", "c", "undeclared"),
            ],
        )
        self.assertEqual(u.started_ms, 42)
        self.assertTrue(u.is_unattributed())

        want = manual_id(
            names.DOM_SESSION,
            [
                ("actor", ce_str("unattributed")),
                ("parent", ce_null()),
                ("kind", ce_str("work")),
                ("grant", ce_null()),
                ("instruction_ref", ce_str("git-replay")),
                ("instruction_hash", ce_bytes(fixed_hash)),
                ("tool", ce_str("load_git")),
                ("proposal_hash", ce_null()),
                ("scope", ce_null()),
                (
                    "touched",
                    ce_list(
                        [
                            ce_list([ce_str("card"), ce_str("z")]),
                            ce_list([ce_str("note"), ce_str("a")]),
                            ce_list([ce_str("note"), ce_str("b")]),
                        ]
                    ),
                ),
                (
                    "deletes",
                    ce_list(
                        [
                            ce_list([ce_str("card"), ce_str("d"), ce_str("undeclared")]),
                            ce_list([ce_str("note"), ce_str("c"), ce_str("undeclared")]),
                        ]
                    ),
                ),
                ("started_ms", ce_int(42)),
            ],
        )
        self.assertEqual(u.id(), want)

    def test_any_input_order_gives_the_same_header_and_record(self):
        u = self.make()
        again = st.Session.unattributed(
            [("note", "a"), ("note", "b"), ("card", "z")],
            [("card", "d"), ("note", "c"), ("card", "d")],
            42,
        )
        self.assertEqual(again, u)
        r1 = u.unattributed_record()
        r2 = again.unattributed_record()
        self.assertEqual(r1.encode(), r2.encode())
        self.assertEqual(st.Session.from_record(vr.parse_record_object(r1.encode())), u)

    def test_derived_nonces(self):
        u = self.make()
        sid = u.id()
        rec = u.unattributed_record()
        for i, fld in enumerate(rec.fields):
            want = hashlib.sha256(
                names.DOM_SESSION_NONCE + sid + bytes([i])
            ).digest()[:16]
            self.assertEqual(fld.nonce, want, "nonce of field %d" % i)
            self.assertEqual(fld.nonce, st.Session.derived_nonce(sid, i))

    def test_limits_and_identity(self):
        with self.assertRaises(st.SystableError):
            st.Session.unattributed([], [], 0)
        with self.assertRaises(st.SystableError):
            st.Session.unattributed([("", "a")], [], 1)
        with self.assertRaises(st.SystableError):
            sample().unattributed_record()

        u = self.make()
        later = st.Session.unattributed(u.touched, [(d.table, d.id) for d in u.deletes], 43)
        self.assertNotEqual(later.id(), u.id())
        fewer = st.Session.unattributed([("card", "z")], [(d.table, d.id) for d in u.deletes], 42)
        self.assertNotEqual(fewer.id(), u.id())

    def test_forged_headers_are_refused(self):
        u = st.Session.unattributed([("note", "a")], [("note", "b")], 7)
        forged = [
            ("git id in the ref", st.Session("unattributed", None, "work", None, "git:not-a-hash", h(9), "load_git", None, None, u.touched, u.deletes, 7)),
            ("old style ref", st.Session("unattributed", None, "work", None, "git:" + h(1)[:20].hex(), u.instruction_hash, "load_git", None, None, u.touched, u.deletes, 7)),
            ("other instruction hash", st.Session("unattributed", None, "work", None, "git-replay", hashlib.sha256(b"\x01" * 20).digest(), "load_git", None, None, u.touched, u.deletes, 7)),
            ("other tool", st.Session("unattributed", None, "work", None, "git-replay", u.instruction_hash, "load", None, None, u.touched, u.deletes, 7)),
            ("a parent", st.Session("unattributed", h(1), "work", None, "git-replay", u.instruction_hash, "load_git", None, None, u.touched, u.deletes, 7)),
            ("a grant", st.Session("unattributed", None, "work", h(2), "git-replay", u.instruction_hash, "load_git", None, None, u.touched, u.deletes, 7)),
            ("a proposal", st.Session("unattributed", None, "work", None, "git-replay", u.instruction_hash, "load_git", h(4), None, u.touched, u.deletes, 7)),
            ("a scope", st.Session("unattributed", None, "work", None, "git-replay", u.instruction_hash, "load_git", None, "x", u.touched, u.deletes, 7)),
            ("kind", st.Session("unattributed", None, "revert", None, "git-replay", u.instruction_hash, "load_git", None, None, u.touched, u.deletes, 7)),
            ("declared reason", st.Session("unattributed", None, "work", None, "git-replay", u.instruction_hash, "load_git", None, None, u.touched, [st.Deletion("note", "b", "dup")], 7)),
            ("unsorted touched", st.Session("unattributed", None, "work", None, "git-replay", u.instruction_hash, "load_git", None, None, [("note", "b"), ("note", "a")], u.deletes, 7)),
            ("repeated touched", st.Session("unattributed", None, "work", None, "git-replay", u.instruction_hash, "load_git", None, None, [("note", "a"), ("note", "a")], u.deletes, 7)),
        ]
        for what, f in forged:
            with self.subTest(what=what):
                self.assertFalse(f.is_unattributed())
                with self.assertRaises(st.SystableError):
                    f.id()
                with self.assertRaises(st.SystableError):
                    f.unattributed_record()
                with self.assertRaises(st.SystableError):
                    f.to_record(nonces(1))

        self.assertTrue(u.is_unattributed())
        with self.assertRaises(st.SystableError):
            u.to_record(nonces(1))
        rec = u.unattributed_record()
        self.assertEqual(st.Session.from_record(rec), u)
        random_nonce = copy.deepcopy(rec)
        random_nonce.fields[3].nonce = b"\xee" * 16
        with self.assertRaises(st.SystableError):
            st.Session.from_record(random_nonce)

        # A forged record whose id matches its forged content is still refused.
        fields = fields_of(rec)
        fields[4] = ("instruction_ref", vr.Str("git:not-a-hash"))
        fields[5] = ("instruction_hash", vr.Bytes(h(9)))
        fid = manual_id(names.DOM_SESSION, [(k, vr.ce_encode(v)) for k, v in fields])
        with self.assertRaises(st.SystableError):
            st.Session.from_record(raw("_sessions", fid.hex(), fields))
        self.assertEqual(forged[0][1].actor, "unattributed")


# ---------------------------------------------------------------------------
# 其他系統表
# ---------------------------------------------------------------------------
class SystemTableTest(unittest.TestCase):
    def test_revert(self):
        rv = st.Revert(h(1), h(2), "bad-batch")
        pairs = [
            ("session", ce_bytes(h(1))),
            ("by_session", ce_bytes(h(2))),
            ("reason", ce_str("bad-batch")),
        ]
        self.assertEqual(rv.id(), manual_id(names.DOM_REVERT, pairs))
        self.assertEqual(st.Revert.from_record(rv.to_record(nonces(1))), rv)
        self.assertNotEqual(st.Revert(h(1), h(2), "other").id(), rv.id())
        with self.assertRaises(st.SystableError):
            st.Revert(st.ZERO32, h(2), "bad-batch").id()

    def test_suspend_and_lift(self):
        sus = st.Suspension("suspend", h(1), "maintainer-1", "runaway")
        sus_id = sus.id()
        self.assertEqual(
            sus_id,
            manual_id(
                names.DOM_SUSPEND,
                [
                    ("kind", ce_str("suspend")),
                    ("session", ce_bytes(h(1))),
                    ("by", ce_str("maintainer-1")),
                    ("reason", ce_str("runaway")),
                ],
            ),
        )
        self.assertEqual(st.Suspension.from_record(sus.to_record(nonces(2))), sus)

        lift = st.Suspension("lift", sus_id, "owner")
        self.assertEqual(
            lift.id(),
            manual_id(
                names.DOM_SUSPEND,
                [
                    ("kind", ce_str("lift")),
                    ("suspend", ce_bytes(sus_id)),
                    ("by", ce_str("owner")),
                ],
            ),
        )
        self.assertEqual(st.Suspension.from_record(lift.to_record(nonces(3))), lift)
        with self.assertRaises(st.SystableError):
            st.Suspension("lift", sus_id, "").id()

        lf = fields_of(lift.to_record(nonces(3)))
        lf[0] = ("kind", vr.Str("unlift"))
        with self.assertRaises(st.SystableError):
            st.Suspension.from_record(raw("_suspends", lift.id().hex(), lf))

    def test_grant(self):
        g = grant()
        self.assertEqual(g.id(), manual_id(names.DOM_GRANT, grant_pairs(g)))
        rec = st.Grant.from_record(g.to_record(nonces(4)))
        self.assertEqual(rec, g)
        self.assertEqual(rec.to_record(nonces(4)).fields[-1].name, "sigs")

        unsigned = st.Grant(
            g.actor, g.scope, g.tables, dict(g.limits), g.max_level_touched,
            g.max_loss_weight, g.expires_ms, g.instruction_ref, g.instruction_hash,
            g.issued_by, [],
        )
        self.assertEqual(unsigned.id(), g.id(), "signatures are not in the id")

        ids = {g.id()}
        edits = [
            lambda v: setattr(v, "actor", "agent-b"),
            lambda v: setattr(v, "scope", "table:card"),
            lambda v: v.tables.pop(),
            lambda v: v.limits.__setitem__("insert", v.limits["insert"] + 1),
            lambda v: v.limits.__setitem__("modify", v.limits["modify"] + 1),
            lambda v: v.limits.__setitem__("delete", v.limits["delete"] + 1),
            lambda v: setattr(v, "max_level_touched", v.max_level_touched + 1),
            lambda v: setattr(v, "max_loss_weight", v.max_loss_weight + 1),
            lambda v: setattr(v, "expires_ms", v.expires_ms + 1),
            lambda v: setattr(v, "instruction_ref", "T-18"),
            lambda v: setattr(v, "instruction_hash", h(9)),
            lambda v: setattr(v, "issued_by", "owner"),
        ]
        for i, edit in enumerate(edits):
            v = copy.deepcopy(g)
            edit(v)
            self.assertNotIn(v.id(), ids, "grant edit %d is not in the id" % i)
            ids.add(v.id())
        self.assertEqual(len(ids), 13, "all twelve grant id fields are covered")

        bad = copy.deepcopy(g)
        bad.tables = ["note", "card"]
        with self.assertRaises(st.SystableError):
            bad.id()

        bad = copy.deepcopy(g)
        bad.sigs = [b"not a signature"]
        with self.assertRaises(st.SystableError):
            bad.to_record(nonces(1))

        gf = fields_of(g.to_record(nonces(4)))
        gf[4] = ("max_level_touched", vr.Int(256))
        with self.assertRaises(st.SystableError):
            st.Grant.from_record(raw("_grants", g.id().hex(), gf))

    def test_report(self):
        rep = st.Report(h(8), b"report body")
        rec = rep.to_record(nonces(6))
        self.assertEqual(rec.table, "_reports")
        self.assertEqual(rec.id, h(8).hex())
        self.assertEqual(st.Report.from_record(rec), rep)

        for what, rid, table in [
            ("not hex", "XYZ", "_reports"),
            ("upper case", h(0xAB).hex().upper(), "_reports"),
            ("zero", st.ZERO32.hex(), "_reports"),
            ("other table", h(8).hex(), "_reverts"),
        ]:
            with self.subTest(what=what):
                with self.assertRaises(st.SystableError):
                    st.Report.from_record(raw(table, rid, fields_of(rec)))

        self.assertEqual(st.parse_sshsig(sig_blob()), sig_blob())


# ---------------------------------------------------------------------------
# 原因代碼
# ---------------------------------------------------------------------------
class ReasonCodeTest(unittest.TestCase):
    def test_valid_codes(self):
        longest = "a" * 32
        longest_dashed = "a" * 15 + "-" + "b" * 16
        for ok in ["a", "a-b", "undeclared", "bad-batch", "same-as-other", longest, longest_dashed]:
            with self.subTest(code=ok):
                self.assertEqual(st.reason_code(ok), ok)
        self.assertEqual(st.MAX_REASON_CODE_LEN, 32)

    def test_invalid_codes(self):
        bad = [
            "",
            "a" * 33,
            "bad batch",
            "Duplicate",
            "dup1",
            "bad_batch",
            "caf\u00e9",
            "a\0",
            "a\n",
            "2026-11-28",
            "x:y",
            "-",
            "--",
            "-dup",
            "dup-",
            "bad--batch",
        ]
        for b in bad:
            with self.subTest(code=b):
                with self.assertRaises(st.SystableError):
                    st.reason_code(b)

    def test_every_reason_position_checks(self):
        bad = ["", "a" * 33, "bad batch", "Duplicate", "dup1", "bad_batch", "caf\u00e9", "a\0", "a\n", "2026-11-28", "x:y", "-", "--", "-dup", "dup-", "bad--batch"]
        session_rec = sample().to_record(nonces(1))
        revert_rec = st.Revert(h(1), h(2), "undo").to_record(nonces(2))
        adopt_rec = adopt_delete().to_record(nonces(3))
        suspend_rec = st.Suspension("suspend", h(1), "owner", "runaway").to_record(nonces(7))

        # The same edits with a code decode.
        st.Suspension.from_record(with_field(suspend_rec, names.DOM_SUSPEND, 3, vr.Str("merged")))
        st.Session.from_record(
            with_field(session_rec, names.DOM_SESSION, 10, vr.List([vr.List([vr.Str("note"), vr.Str("b"), vr.Str("merged")])]))
        )
        st.Revert.from_record(with_field(revert_rec, names.DOM_REVERT, 2, vr.Str("merged")))
        st.Adopt.from_record(with_field(adopt_rec, names.DOM_ADOPT, 7, vr.Str("merged")))

        for b in bad:
            with self.subTest(code=b):
                sess = copy.deepcopy(sample())
                sess.deletes = [st.Deletion("note", "b", b)]
                rv = st.Revert(h(1), h(2), b)
                ad = st.Adopt(h(0x11), "delete", "note", "b", None, h(0x22), h(0x33), b, None)
                sus = st.Suspension("suspend", h(1), "owner", b)

                for obj, maker in [(sess, "id"), (rv, "id"), (ad, "id"), (sus, "id")]:
                    with self.assertRaises(st.SystableError):
                        getattr(obj, maker)()
                for obj in (sess, rv, ad, sus):
                    with self.assertRaises(st.SystableError):
                        obj.to_record(nonces(8))

                deletes = vr.List([vr.List([vr.Str("note"), vr.Str("b"), vr.Str(b)])])
                with self.assertRaises(st.SystableError):
                    st.Session.from_record(with_field(session_rec, names.DOM_SESSION, 10, deletes))
                with self.assertRaises(st.SystableError):
                    st.Revert.from_record(with_field(revert_rec, names.DOM_REVERT, 2, vr.Str(b)))
                with self.assertRaises(st.SystableError):
                    st.Adopt.from_record(with_field(adopt_rec, names.DOM_ADOPT, 7, vr.Str(b)))
                with self.assertRaises(st.SystableError):
                    st.Suspension.from_record(with_field(suspend_rec, names.DOM_SUSPEND, 3, vr.Str(b)))

    def test_every_deletion_is_checked(self):
        two = copy.deepcopy(sample())
        two.deletes = [
            st.Deletion("note", "a", "dup"),
            st.Deletion("note", "b", "Dup"),
        ]
        with self.assertRaises(st.SystableError):
            two.id()

    def test_undeclared_is_a_code_and_lift_has_no_reason(self):
        u = st.Session.unattributed([], [("note", "b")], 9)
        self.assertEqual(u.reason_for("note", "b"), "undeclared")
        self.assertEqual(st.Session.from_record(u.unattributed_record()), u)
        sus = st.Suspension("suspend", h(1), "owner", "runaway")
        lift = st.Suspension("lift", sus.id(), "owner")
        self.assertEqual(st.Suspension.from_record(lift.to_record(nonces(9))), lift)


# ---------------------------------------------------------------------------
# _adopts
# ---------------------------------------------------------------------------
class AdoptTest(unittest.TestCase):
    def test_golden_ids_from_rust(self):
        for a, golden, seed in [
            (adopt_write(), "9491e2e22b69be117eb6abff11831ed899665d2fac8c7e69eb879a1722eee053", 1),
            (adopt_delete(), "d6e5b72538bb74adaeb0223ac74934add6fed26045a45e3ed2986bf2a523723e", 2),
        ]:
            with self.subTest(kind=a.kind):
                rec = a.to_record(nonces(seed))
                self.assertEqual(rec.table, "_adopts")
                self.assertEqual(
                    [f.name for f in rec.fields],
                    ["from", "kind", "table", "id", "field", "to", "by", "reason", "supersedes"],
                )
                self.assertEqual(a.id(), manual_id(names.DOM_ADOPT, adopt_pairs(a)))
                self.assertEqual(a.id().hex(), golden)
                self.assertEqual(a.to_record(nonces(seed + 100)).id, rec.id)

    def test_id_covers_every_field(self):
        w = adopt_write()
        d = adopt_delete()
        ids = {w.id(), d.id()}
        edits = [
            lambda a: setattr(a, "from_", h(0x55)),
            lambda a: setattr(a, "table", "card"),
            lambda a: setattr(a, "record_id", "a-2"),
            lambda a: setattr(a, "field", None),
            lambda a: setattr(a, "field", "title"),
            lambda a: setattr(a, "to", h(0x66)),
            lambda a: setattr(a, "by", h(0x77)),
            lambda a: setattr(a, "supersedes", None),
            lambda a: setattr(a, "supersedes", h(0x88)),
        ]
        for i, edit in enumerate(edits):
            v = copy.deepcopy(w)
            edit(v)
            self.assertNotIn(v.id(), ids)
            ids.add(v.id())
            self.assertEqual(st.Adopt.from_record(v.to_record(nonces(20 + i))), v)

        other = copy.deepcopy(d)
        other.reason = "merged"
        self.assertNotIn(other.id(), ids)
        ids.add(other.id())
        as_write = copy.deepcopy(d)
        as_write.kind = "write"
        as_write.reason = None
        self.assertNotIn(as_write.id(), ids)
        ids.add(as_write.id())
        self.assertEqual(len(ids), 13)

    def test_rules(self):
        bad = [
            ("zero from", st.Adopt(st.ZERO32, "write", "note", "a-1", "text", h(0x22), h(0x33), None, h(0x44))),
            ("zero to", st.Adopt(h(0x11), "write", "note", "a-1", "text", st.ZERO32, h(0x33), None, h(0x44))),
            ("zero by", st.Adopt(h(0x11), "write", "note", "a-1", "text", h(0x22), st.ZERO32, None, h(0x44))),
            ("zero supersedes", st.Adopt(h(0x11), "write", "note", "a-1", "text", h(0x22), h(0x33), None, st.ZERO32)),
            ("write with a reason", st.Adopt(h(0x11), "write", "note", "a-1", "text", h(0x22), h(0x33), "why", h(0x44))),
            ("delete without a reason", st.Adopt(h(0x11), "delete", "note", "b", None, h(0x22), h(0x33), None, None)),
            ("delete with an empty reason", st.Adopt(h(0x11), "delete", "note", "b", None, h(0x22), h(0x33), "", None)),
            ("delete with a text reason", st.Adopt(h(0x11), "delete", "note", "b", None, h(0x22), h(0x33), "same as b-2", None)),
            ("delete of one field", st.Adopt(h(0x11), "delete", "note", "b", "text", h(0x22), h(0x33), "duplicate", None)),
            ("empty field", st.Adopt(h(0x11), "write", "note", "a-1", "", h(0x22), h(0x33), None, h(0x44))),
            ("element key as field", st.Adopt(h(0x11), "write", "note", "a-1", "_k", h(0x22), h(0x33), None, h(0x44))),
            ("NUL in field", st.Adopt(h(0x11), "write", "note", "a-1", "a\0b", h(0x22), h(0x33), None, h(0x44))),
            ("long field", st.Adopt(h(0x11), "write", "note", "a-1", "f" * 256, h(0x22), h(0x33), None, h(0x44))),
            ("empty table", st.Adopt(h(0x11), "write", "", "a-1", "text", h(0x22), h(0x33), None, h(0x44))),
            ("long table", st.Adopt(h(0x11), "write", "t" * 129, "a-1", "text", h(0x22), h(0x33), None, h(0x44))),
            ("empty id", st.Adopt(h(0x11), "write", "note", "", "text", h(0x22), h(0x33), None, h(0x44))),
            ("NUL in id", st.Adopt(h(0x11), "write", "note", "a\0", "text", h(0x22), h(0x33), None, h(0x44))),
        ]
        for what, a in bad:
            with self.subTest(what=what):
                with self.assertRaises(st.SystableError):
                    a.id()
                with self.assertRaises(st.SystableError):
                    a.to_record(nonces(1))

        longest = st.Adopt(h(0x11), "write", "note", "i" * 512, "f" * 255, h(0x22), h(0x33), None, h(0x44))
        self.assertEqual(st.Adopt.from_record(longest.to_record(nonces(3))), longest)

    def test_only_the_canonical_layout_is_accepted(self):
        good = fields_of(adopt_write().to_record(nonces(4)))
        good_rid = manual_id(names.DOM_ADOPT, [(k, vr.ce_encode(v)) for k, v in good]).hex()
        self.assertEqual(st.Adopt.from_record(raw("_adopts", good_rid, good)), adopt_write())

        cases = []
        f = list(good)
        f[1] = ("kind", vr.Str("rename"))
        cases.append(("unknown kind", f))
        f = list(good)
        f[1] = ("kind", vr.Str("delete"))
        cases.append(("delete without a reason", f))
        f = list(good)
        f[7] = ("reason", vr.Str("why"))
        cases.append(("write with a reason", f))
        f = list(good)
        f[4] = ("field", vr.Int(1))
        cases.append(("field not a str", f))
        f = list(good)
        f[8] = ("supersedes", vr.Bytes(b"\x01" * 31))
        cases.append(("short supersedes", f))
        f = list(good)
        f[5], f[6] = f[6], f[5]
        cases.append(("to and by swapped", f))
        f = list(good[:-1])
        cases.append(("no supersedes field", f))
        f = list(good) + [("note", vr.NULL)]
        cases.append(("extra field", f))
        f = list(good)
        f[1] = ("kind", vr.Str("Write"))
        cases.append(("kind in upper case", f))

        for what, pairs in cases:
            with self.subTest(what=what):
                rid = manual_id(names.DOM_ADOPT, [(k, vr.ce_encode(v)) for k, v in pairs]).hex()
                with self.assertRaises(st.SystableError):
                    st.Adopt.from_record(raw("_adopts", rid, pairs))

        rid = adopt_write().id().hex()
        other_id = adopt_delete().id().hex()
        with self.assertRaises(st.SystableError):
            st.Adopt.from_record(raw("_adopts", other_id, good))
        with self.assertRaises(st.SystableError):
            st.Adopt.from_record(raw("_reverts", rid, good))
        with self.assertRaises(st.SystableError):
            st.Adopt.from_record(raw("_adopts", rid.upper(), good))


# ---------------------------------------------------------------------------
# 只增表與 scope（11A.1 同節文字）
# ---------------------------------------------------------------------------
class ScopeTest(unittest.TestCase):
    def test_append_only_tables(self):
        self.assertEqual(
            st.APPEND_ONLY_TABLES,
            ("_sessions", "_claims", "_batches", "_seals", "_grants", "_suspends", "_reports", "_adopts"),
        )
        for t in st.APPEND_ONLY_TABLES:
            self.assertTrue(st.is_append_only(t))
        for t in ["_reverts", "_actors", "_schema", "note", "_adopt"]:
            self.assertFalse(st.is_append_only(t), t)

    def test_scope_rules(self):
        self.assertEqual(st.scope_rule("_sessions"), st.SCOPE_MONTH)
        for t in ["_grants", "_reverts", "_suspends", "_reports", "_adopts"]:
            self.assertEqual(st.scope_rule(t), st.SCOPE_ID_PREFIX, t)
        for t in ["_claims", "_batches", "_seals"]:
            self.assertEqual(st.scope_rule(t), st.SCOPE_UNSET, t)
        for t in ["_actors", "_schema", "note", ""]:
            self.assertIsNone(st.scope_rule(t), t)

    def test_id_scope(self):
        rid = adopt_write().id().hex()
        self.assertEqual(st.id_scope("_adopts", rid), "94")
        self.assertEqual(st.id_scope("_reports", h(0xAB).hex()), "ab")
        self.assertEqual(st.id_scope("_grants", h(0x01).hex()), "01")
        for table, bad in [
            ("_sessions", rid),
            ("_claims", rid),
            ("note", rid),
            ("_adopts", rid.upper()),
            ("_adopts", rid[:-1]),
            ("_adopts", rid + "0"),
            ("_adopts", "zz" * 32),
        ]:
            with self.subTest(table=table, rid=bad):
                with self.assertRaises(st.SystableError):
                    st.id_scope(table, bad)

    def test_month_scope(self):
        for ms, month in [
            (1, "1970-01"),
            (1_700_000_000_000, "2023-11"),
            (946_684_799_999, "1999-12"),
            (946_684_800_000, "2000-01"),
            (1_709_251_199_999, "2024-02"),
            (1_709_251_200_000, "2024-03"),
            (253_402_300_799_999, "9999-12"),
            (253_402_300_800_000, "10000-01"),
        ]:
            self.assertEqual(st.month_scope(ms), month, ms)
        self.assertEqual(st.month_scope(sample().started_ms), "2023-11")


if __name__ == "__main__":
    unittest.main()
