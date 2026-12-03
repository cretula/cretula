# -*- coding: utf-8 -*-
"""test_e8_t2_ref.py -- e8_t2_ref.py 的 unittest 與偵測向量。

向量是這份參考自己算出的固定輸入 → 十六進位，Rust（tests/e8_t2.rs）逐位元組比。
重產：python3 test_e8_t2_ref.py --emit > e8_t2_vectors.json
e8_vectors.json 原有的葉不動；偵測與控制列向量全在 e8_t2_vectors.json。
"""

from __future__ import annotations

import json
import os
import sys
import unittest

import cretula_ref as V
import e4_evidence_ref as EV
import e8_ref as E
import e8_t2_ref as G
import systables_ref as S
import text_ref as T

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_PATH = os.path.join(HERE, "e8_t2_vectors.json")
NOTE = (
    "e8_t2_ref.py 的偵測向量（本參考實作算出）。report_* 是偵測結果放進報告後的本文"
    "與 report_hash；row_* 是 _guard／_schema 列的頂層欄位 CE（List[List[名稱, 值]]）。"
    "固定輸入在 test_e8_t2_ref.py。vectors 是 23 葉（tests/e8_t2.rs 比）；"
    "control_vectors 是控制列整合的葉（tests/e8_t4_control.rs 比）："
    "report_t4／report_hash_t4 是 limits、recycle、retention、grants、inv-*、_suspends 同一步的報告，"
    "row_limits_*、row_recycle_default、row_retention_*、row_inv_<種類> 是各列的頂層欄位 CE。"
)
T_MS = 1_700_000_000_000
DAY = 86_400_000
DIMS = {"places": ["region"]}


def H(b):
    return bytes([b]) * 32


def nonce_seq(seed):
    counter = [0]

    def take():
        i = counter[0]
        counter[0] += 1
        return bytes([seed]) * 15 + bytes([i])

    return take


def rec(table, rid, pairs, seed):
    take = nonce_seq(seed)
    return V.Record(table, rid, [V.Field(n, take(), E._as_value(v)) for n, v in pairs])


def full(table, rid, pairs, seed):
    return E.Version.full(rec(table, rid, pairs, seed))


def header(actor="kim", seed=0xA0):
    session = S.Session(actor=actor, parent=None, kind="work", grant=None, instruction_ref="ticket-1",
                        instruction_hash=H(0x01), tool="cli", proposal_hash=None, scope=None,
                        touched=[], deletes=[], started_ms=T_MS)
    return session.to_record(nonce_seq(seed))


def ins(r):
    return E.op_insert((r.table, r.id), E.Version.full(r))


def place(rid, region, name, body, seed):
    return rec("places", rid, [("region", V.Str(region)), ("name", V.Str(name)), ("body", V.Str(body))], seed)


def guard_rec(rid, row, seed):
    take = nonce_seq(seed)
    return V.Record("_guard", rid, [V.Field(n, take(), v) for n, v in G.guard_fields(row)])


def schema_rec(table, profiles, seed):
    take = nonce_seq(seed)
    return V.Record("_schema", table, [V.Field(n, take(), v) for n, v in G.schema_fields(profiles)])


def detectors(**kw):
    d = G.default_detectors()
    d.update(kw)
    return ("detectors", d)


def local(base, ops, head=None):
    head = head or header()
    return E.materialize(base, [ins(head)] + ops, ("local", bytes.fromhex(head.id)))


def inputs(base, m, **kw):
    controls = kw.pop("controls", {})
    cfg = G.config_from_effective(controls)
    inp = {
        "base": base,
        "step": m,
        "groups": E.count_groups(m, base, cfg.groups),
        "config": cfg,
        "controls": controls,
        "levels": {},
        "trust": {"audits_invalidated": 0, "claims_gained": 0, "claims_lost": 0},
        "reviews": None,
        "scripts": None,
        "anchor_extended": False,
        "scope": ("undeclared",),
        "rate": (T_MS, []),
        "drift": ("never",),
        "missing": [],
    }
    inp.update(kw)
    return inp


def groups_control():
    return {("_guard", "groups"): E.Version.full(guard_rec("groups", ("groups", [("places", ["region"])]), 0x70))}


# ---------------------------------------------------------------- 三個向量情境
def mixed_base():
    base = {}
    for i in range(20):
        r = place("e%02d" % i, "east", "name %02d long enough text" % i, "body %d" % i, i + 1)
        base[(r.table, r.id)] = E.Version.full(r)
    for i in range(2):
        r = place("w%d" % i, "west", "west %d" % i, "wb %d" % i, 0x40 + i)
        base[(r.table, r.id)] = E.Version.full(r)
    return base


def mixed_ops():
    return [
        E.op_delete(("places", "e00")),
        E.op_patch(("places", "e01"), [V.Field("name", bytes([0x91]) * 16, V.Str(""))]),
        E.op_patch(("places", "e02"), [V.Field("body", bytes([0x92]) * 16, V.Str("caf\u00c3\u00a9"))]),
        ins(place("n1", "north", "new", "fresh", 0x50)),
        E.op_delete(("places", "w0")),
        E.op_delete(("places", "w1")),
        ins(rec("_canary", "c1", [("bait", V.Str("x"))], 0x51)),
    ]


def mixed_inputs():
    base = mixed_base()
    m = local(base, mixed_ops())
    drift = ("baseline", H(0x5A), [("places", (V.Str("east"),), 20, {"e00": H(0x61), "e03": H(0x62)}, {"e03"})])
    return base, m, inputs(
        base, m,
        controls=groups_control(),
        levels={("places", "e01"): (3, 1), ("places", "e00"): (4, 4), ("places", "e05"): (2, 0)},
        rate=(T_MS, [(T_MS - DAY, 5000), (T_MS - 1000, 100)]),
        drift=drift,
        trust={"audits_invalidated": 2, "claims_gained": 1, "claims_lost": 3},
    )


def controls_base():
    h0 = guard_rec("detectors", detectors(), 0x71)
    actor = rec("_actors", "kim", [("role", V.Str("maintainer"))], 0x72)
    return {("_guard", "detectors"): E.Version.full(h0), ("_actors", "kim"): E.Version.full(actor)}


def controls_ops():
    return [
        E.op_replace(("_guard", "detectors"), E.Version.full(guard_rec("detectors", detectors(a7_loss=60), 0x73))),
        ins(schema_rec("places", [("body", "technical")], 0x74)),
        ins(guard_rec("protected", ("protected", [("places", "name")]), 0x75)),
        ins(rec("_guard", "bogus", [("x", V.Int(1))], 0x76)),
        E.op_replace(("_actors", "kim"), E.Version.full(rec("_actors", "kim", [("role", V.Str("owner"))], 0x77))),
        ins(rec("_suspends", "s1", [("session", V.Bytes(H(0x78)))], 0x78)),
        E.op_insert(("_guard", "lexicon"), E.Version.masked(H(0x79))),
    ]


def controls_inputs():
    base = controls_base()
    m = local(base, controls_ops())
    return base, m, inputs(
        base, m,
        controls=dict(base),
        levels=None,
        rate=None,
        drift=("missing",),
        anchor_extended=True,
        missing=[("a5", "places", None, "no-index"), ("a9", "_canary", "c9", "masked-input"),
                 ("a3", None, None, "missing-input")],
    )


LONG = "x" * 255


def content_ops():
    ops = []
    for i in range(2):
        ops.append(ins(place("d%d" % i, "east", "same name", "same body", 0x10 + i)))
    for i in range(5):
        ops.append(ins(place("t%d" % i, "east", "dear customer we regret %d" % i, "b%d" % i, 0x20 + i)))
    for i in range(5):
        ops.append(ins(rec("notes", "n%d" % i, [("text", V.Str(LONG))], 0x30 + i)))
    ops.append(ins(place("r1", "west", "Here is the updated text", "see {placeholder} and [todo]", 0x3A)))
    ops.append(ins(place("r2", "east", "uses banned-word here", "ok", 0x3B)))
    return ops


def content_inputs():
    base = {}
    for i in range(3):
        r = place("b%d" % i, "east", "base %d" % i, "base body %d" % i, 0x60 + i)
        base[(r.table, r.id)] = E.Version.full(r)
    m = E.materialize(base, content_ops(), ("replay", T_MS))
    controls = groups_control()
    lex = guard_rec("lexicon", lexicon(["banned-word"]), 0x7A)
    controls[("_guard", "lexicon")] = E.Version.full(lex)
    east = lambda table, record: table == "places" and E._record_field(record, "region") == V.Str("east")
    return base, m, inputs(base, m, controls=controls, scope=("session", east))


def lexicon(terms, **kw):
    d = G.default_lexicon()
    d["terms"] = list(terms)
    d.update(kw)
    return ("lexicon", d)


FROZEN = ("freeze", (True, 3, "ops-halt", (H(0x81), H(0x82) + H(0x83))))


def extra_inputs():
    """邊界與補強路徑：A4 文字種類、lexicon 比對規則、A10 舊側讀不到、
    解不開的 freeze 列、A13 解不開的標頭。"""
    base = {}
    for r in (place("p1", "east", "hello world", "plain", 0x01),
              rec("_actors", "kim", [("role", V.Str("maintainer"))], 0x02),
              rec("_policy", "p", [("rules", V.Str("old"))], 0x03)):
        base[(r.table, r.id)] = E.Version.full(r)
    lang = lambda rid, code, text, seed: rec("places", rid, [("lang", V.Str(code)), ("text", V.Str(text))], seed)
    ops = [
        ins(lang("x1", "en", "\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440", 0x11)),
        ins(lang("x2", "en", "plain latin", 0x12)),
        ins(lang("x3", "en", "This is a BAD WORD here and badness", 0x13)),
        ins(rec("notes", "n1", [("lang", V.Str("zz")), ("text", V.Str("x"))], 0x14)),
        E.op_replace(("_actors", "kim"), E.Version.full(rec("_actors", "kim", [("role", V.Str("owner"))], 0x15))),
        E.op_replace(("_policy", "p"), E.Version.full(rec("_policy", "p", [("rules", V.Str("new"))], 0x16))),
        ins(rec("_guard", "freeze", [("frozen", V.Bool(True)), ("freeze_epoch", V.Int(1)),
                                     ("reason", V.Str("BAD!")), ("sig", V.NULL)], 0x17)),
        ins(rec("_sessions", "cd" * 32, [("x", V.Int(1))], 0x18)),
    ]
    m = local(base, ops)
    controls = {
        ("_actors", "kim"): E.Version.masked(H(0x21)),
        ("_policy", "p"): E.Version.masked(H(0x22)),
        ("_guard", "lexicon"): E.Version.full(guard_rec(
            "lexicon", lexicon(["bad", "bad word"], case_fold=True, longest_match=True, word_boundary=True), 0x23)),
    }
    return base, m, inputs(base, m, controls=controls, scripts={"en": {"latin"}})


def report_of(base, m, inp):
    det = G.detect(inp)
    return G.detection_report(m, inp["groups"], det)


# ---------------------------------------------------------------- 控制列整合
def limits(**kw):
    d = G.default_limits()
    d.update(kw)
    return ("limits", d)


def recycle(**kw):
    d = G.default_recycle()
    d.update(kw)
    return ("recycle", d)


def retention(**kw):
    d = G.default_retention()
    d.update(kw)
    return ("retention", d)


def inv(rule_id, kind, table, strength="hard", **kw):
    rule = {"id": rule_id, "kind": kind, "table": table, "strength": strength}
    rule.update(kw)
    return ("inv", ("inv-" + rule_id, rule))


RULES = (
    ("not_empty", inv("notes-text", "not_empty", "notes", field="text")),
    ("forbid_field", inv("no-grade", "forbid_field", "notes", field="grade")),
    ("ref_exists", inv("place-ref", "ref_exists", "notes", "soft", field="place", target="places")),
    ("unique", inv("notes-unique", "unique", "notes", field="text", scope=["kind", "lang"])),
    ("min_count", inv("min-zone", "min_count", "notes", dims=["zone"], min=5,
                      required=[[V.Str("east")], [V.Str("west")]])),
    ("max_count", inv("max-zone", "max_count", "notes", dims=["zone", "kind"], max=100)),
)


def suspend_rec(session, seed):
    return S.Suspension("suspend", session, "kim", "ops-halt").to_record(nonce_seq(seed))


def lift_rec(suspend_id, seed):
    return S.Suspension("lift", suspend_id, "kim").to_record(nonce_seq(seed))


def t4_base():
    base = {}
    for rid, row, seed in (("limits", limits(), 0x80), ("recycle", recycle(), 0x81), ("retention", retention(), 0x82),
                           ("inv-old-min", inv("old-min", "min_count", "notes", dims=["zone"], min=2, required=[]),
                            0x83)):
        base[("_guard", rid)] = E.Version.full(guard_rec(rid, row, seed))
    return base


def t4_ops():
    return [
        E.op_replace(("_guard", "limits"), E.Version.full(guard_rec("limits", limits(max_file_bytes=8 << 30), 0x84))),
        E.op_replace(("_guard", "recycle"), E.Version.full(guard_rec("recycle", recycle(min_age_days=7), 0x85))),
        E.op_replace(("_guard", "retention"),
                     E.Version.full(guard_rec("retention", retention(keep_last=10, keep_since=30), 0x86))),
        ins(rec("_guard", "grants", [("w_small", V.Int(10000))], 0x87)),
        ins(guard_rec("inv-notes-unique", inv("notes-unique", "unique", "notes", "soft", field="text", scope=[]),
                      0x88)),
        E.op_delete(("_guard", "inv-old-min")),
        ins(rec("_guard", "inv-retention_ge_window", G.rule_fields(
            {"id": "x", "kind": "not_empty", "table": "notes", "strength": "hard", "field": "text"}), 0x89)),
        ins(suspend_rec(H(0x8A), 0x8B)),
        ins(lift_rec(H(0x8C), 0x8D)),
        ins(rec("_suspends", "zz", [("kind", V.Str("suspend"))], 0x8E)),
    ]


def t4_inputs():
    base = t4_base()
    m = local(base, t4_ops())
    return base, m, inputs(base, m, controls=dict(base))


def control_vectors_payload():
    out = {}
    base, m, inp = t4_inputs()
    body = report_of(base, m, inp)
    out["report_t4"] = body.hex()
    out["report_hash_t4"] = E.report_hash(body).hex()
    out["row_limits_default"] = row_bytes(G.guard_fields(limits())).hex()
    out["row_limits_tuned"] = row_bytes(G.guard_fields(limits(
        emergency_bytes=8 << 20, max_file_bytes=1 << 30, reserve_percent=20, warn_file_bytes=512 << 20))).hex()
    out["row_recycle_default"] = row_bytes(G.guard_fields(recycle())).hex()
    out["row_retention_all"] = row_bytes(G.guard_fields(retention())).hex()
    out["row_retention_prune"] = row_bytes(G.guard_fields(
        retention(keep_last=10, keep_sealed=False, keep_since=30))).hex()
    for kind, row in RULES:
        out["row_inv_" + kind] = row_bytes(G.guard_fields(row)).hex()
    return out


def row_bytes(fields):
    return V.ce_encode(V.List([V.List([V.Str(n), v]) for n, v in fields]))


def a5cap_inputs():
    """兩筆相同內容、a5_max_pairs 差一：近似不比，exact 仍命中。"""
    base = {}
    ops = [ins(rec("t", "x1", [("s", V.Str("same words"))], 1)),
           ins(rec("t", "x2", [("s", V.Str("same words"))], 2))]
    m = local(base, ops)
    controls = {("_guard", "detectors"): E.Version.full(guard_rec("detectors", detectors(a5_max_pairs=1), 2))}
    return base, m, inputs(base, m, controls=controls)


def a5_denominator_inputs(at_threshold):
    """2 exact hits over 39 or 40 candidates with SimHash features."""
    base = {("t", "old"): E.Version.full(rec("t", "old", [("s", V.Str("base only words here"))], 9))}
    ops = [ins(rec("t", "d0", [("s", V.Str("duplicate words here"))], 1)),
           ins(rec("t", "d1", [("s", V.Str("duplicate words here"))], 2))]
    ops += [ins(rec("t", "u%02d" % i, [("s", V.Str("unique words %02d xx" % i))], 3))
            for i in range(38 if at_threshold else 37)]
    ops += [ins(rec("t", "p%d" % i, [("s", V.Str("!" * i))], 4)) for i in range(1, 6)]
    m = local(base, ops)
    controls = {("_guard", "detectors"): E.Version.full(guard_rec("detectors", detectors(a5_max_pairs=1), 2))}
    return base, m, inputs(base, m, controls=controls)


def vectors_payload():
    out = {}
    for name, fn in (("mixed", mixed_inputs), ("controls", controls_inputs), ("content", content_inputs),
                     ("extra", extra_inputs), ("a5cap", a5cap_inputs),
                     ("a5denom39", lambda: a5_denominator_inputs(False)),
                     ("a5denom40", lambda: a5_denominator_inputs(True))):
        base, m, inp = fn()
        body = report_of(base, m, inp)
        out["report_%s" % name] = body.hex()
        out["report_hash_%s" % name] = E.report_hash(body).hex()
    out["row_detectors_default"] = row_bytes(G.guard_fields(detectors())).hex()
    out["row_detectors_tuned"] = row_bytes(G.guard_fields(detectors(a2_coverage_min=3, off=["a10", "a2"]))).hex()
    out["row_groups"] = row_bytes(G.guard_fields(("groups", [("places", ["region", "kind"]), ("zz", ["a"])]))).hex()
    out["row_protected"] = row_bytes(G.guard_fields(("protected", [("places", "body"), ("places", "name")]))).hex()
    out["row_lexicon"] = row_bytes(G.guard_fields(lexicon(["banned-word", "lorem"]))).hex()
    out["row_lexicon_rules"] = row_bytes(G.guard_fields(
        lexicon(["bad"], case_fold=True, longest_match=True, version=2, word_boundary=True))).hex()
    out["row_freeze_frozen"] = row_bytes(G.guard_fields(FROZEN)).hex()
    out["row_freeze_open"] = row_bytes(G.guard_fields(("freeze", (False, 4, None, None)))).hex()
    out["row_schema"] = row_bytes(G.schema_fields([("body", "technical"), ("raw_html", "raw")])).hex()
    return out


# ---------------------------------------------------------------- 單元測試
def codes(det):
    return sorted(set(h[0].items[0].text for h in det.hits))


def rows_of(det):
    return {(r[0].items[0].text, V.ce_encode(r[0].items[2])): r for r in det.reasons()}


class A1Thresholds(unittest.TestCase):
    def score_case(self, deletes, modifies, inserts):
        base = {}
        ops = []
        levels = {}
        for i in range(deletes):
            r = rec("t", "d%03d" % i, [("v", V.Int(i))], 1)
            base[("t", r.id)] = E.Version.full(r)
            ops.append(E.op_delete(("t", r.id)))
            levels[("t", r.id)] = (4, 4)
        for i in range(modifies):
            r = rec("t", "m%03d" % i, [("v", V.Int(i))], 2)
            base[("t", r.id)] = E.Version.full(r)
            ops.append(E.op_patch(("t", r.id), [V.Field("v", bytes([3]) * 16, V.Int(-1))]))
            levels[("t", r.id)] = (4, 4)
        for i in range(inserts):
            ops.append(ins(rec("t", "i%03d" % i, [("v", V.Int(i))], 4)))
        m = local(base, ops)
        return G.detect(inputs(base, m, levels=levels))

    def test_six_points(self):
        # 標頭本身是 D0 新增 1 分；刪 D4 = 240、改 D4 = 80。
        cases = [
            ((8, 1, 0), 2001, "low"),
            ((8, 0, 79), 2000, None),
            ((41, 2, 0), 10001, "high"),
            ((41, 1, 79), 10000, "low"),
            ((83, 1, 0), 20001, "reject"),
            ((83, 0, 79), 20000, "high"),
        ]
        for (d, mo, i), score, sev in cases:
            det = self.score_case(d, mo, i)
            self.assertEqual(det.trust["a1_score"], score)
            got = [r[1] for r in det.reasons() if r[0].items[0].text == "a1-blast-radius"]
            self.assertEqual(got, [] if sev is None else [sev], score)


class A14Window(unittest.TestCase):
    def test_left_end_and_sum(self):
        base = {}
        m = local(base, [])
        det = G.detect(inputs(base, m, rate=(T_MS, [(T_MS - DAY, 9000), (T_MS - DAY + 1, 9999)])))
        self.assertEqual(det.rate, (10000, [(T_MS - DAY + 1, 9999)]))
        self.assertNotIn("a14-rate", codes(det))
        det = G.detect(inputs(base, m, rate=(T_MS, [(T_MS - DAY + 1, 10000)])))
        self.assertEqual(det.rate[0], 10001)
        self.assertIn("a14-rate", codes(det))


class A5Distance(unittest.TestCase):
    def test_distance_three_hits_four_does_not(self):
        pair3, pair4 = find_pairs()
        for (a, b), want in ((pair3, True), (pair4, False)):
            base = {}
            m = local(base, [ins(rec("t", "x1", [("s", V.Str(a))], 1)), ins(rec("t", "x2", [("s", V.Str(b))], 2))])
            det = G.detect(inputs(base, m))
            self.assertEqual("a5-duplicate-near" in codes(det), want)


def find_pairs():
    """d=3 與 d=4 的兩對字串，固定搜尋序（Rust 同序）。"""
    words = ["w%d" % i for i in range(64)]
    found = {}
    for i in range(len(words)):
        for j in range(i + 1, len(words)):
            a, b = "alpha beta %s" % words[i], "alpha beta %s" % words[j]
            d = T.distance(T.fingerprint([T.normalize(a)]), T.fingerprint([T.normalize(b)]))
            if d in (3, 4) and d not in found:
                found[d] = (a, b)
            if len(found) == 2:
                return found[3], found[4]
    raise AssertionError("no pairs")


def hit_ids(det, code):
    return [h[2][1] for h in det.hits if h[0].items[0].text == code]


def a5_codes(det):
    return [h[0].items[0].text for h in det.hits if h[0].items[0].text.startswith("a5-")]


def run_rows(rows, max_pairs=None, base=None):
    base = {} if base is None else base
    ops = []
    for i, (rid, fields) in enumerate(rows):
        ops.append(ins(rec("t", rid, [(n, V.Str(v)) for n, v in fields], (i % 200) + 1)))
    m = local(base, ops)
    kw = {}
    if max_pairs is not None:
        kw["controls"] = {("_guard", "detectors"): E.Version.full(
            guard_rec("detectors", detectors(a5_max_pairs=max_pairs), 2))}
    return G.detect(inputs(base, m, **kw))


def slow_exact(items, cands):
    return [i for i in cands if any(
        j != i and items[j]["content"] == items[i]["content"] for j in range(len(items)))]


class A5Groups(unittest.TestCase):
    def test_grouped_exact_matches_slow_pairwise(self):
        def item(content, candidate=True):
            return {"content": content, "candidate": candidate}

        items = [
            item((("s", ("zulu",)),)),
            item((("s", ("alpha",)),)),
            item((("s", ("alpha",)),)),
            item((("s", ("zulu",)),)),
            item((("s", ("paired",)),), False),
            item((("s", ("paired",)),)),
            item((("s", ("hello world extra",)),)),
            item((("p", ("hello",)), ("q", ("world extra",)))),
        ]
        cands = [i for i, x in enumerate(items) if x["candidate"]]
        self.assertEqual(G._exact_candidates(items, cands), slow_exact(items, cands))
        self.assertEqual(G._exact_candidates(items, cands), [0, 1, 2, 3, 5])

    def test_content_key_is_not_a_join(self):
        split = run_rows([("j", [("s", "hello world extra")]), ("s", [("p", "hello"), ("q", "world extra")])])
        self.assertNotIn("a5-duplicate-exact", codes(split))
        order = run_rows([
            ("ab", [("p", "hello"), ("q", "world extra")]),
            ("ba", [("q", "world extra"), ("p", "hello")]),
        ])
        self.assertNotIn("a5-duplicate-exact", codes(order))
        folded = run_rows([("a", [("s", "ABC hello")]), ("w", [("s", "\uff21\uff22\uff23 hello")])])
        self.assertEqual(hit_ids(folded, "a5-duplicate-exact"), ["a", "w"])

    def test_boundary_and_off_by_one(self):
        pair3, _pair4 = find_pairs()
        near = run_rows([("n1", [("s", pair3[0])]), ("n2", [("s", pair3[1])])], max_pairs=2)
        self.assertIn("a5-duplicate-near", codes(near))
        self.assertNotIn(("a5", "resource-limit"), near.unverified)
        over = run_rows([("n1", [("s", pair3[0])]), ("n2", [("s", pair3[1])])], max_pairs=1)
        self.assertNotIn("a5-duplicate-near", codes(over))
        self.assertIn(("a5", "resource-limit"), over.unverified)
        rows = [
            ("x1", [("s", "same words")]),
            ("x2", [("s", "same words")]),
            ("y", [("s", "other words entirely different zz")]),
        ]
        at = run_rows(rows, max_pairs=6)
        self.assertEqual(len(hit_ids(at, "a5-duplicate-exact")), 2)
        self.assertNotIn(("a5", "resource-limit"), at.unverified)
        under = run_rows(rows, max_pairs=5)
        self.assertEqual(hit_ids(under, "a5-duplicate-exact"), ["x1", "x2"])
        self.assertEqual(a5_codes(under)[0], "a5-unverified")
        self.assertTrue(all(c == "a5-duplicate-exact" for c in a5_codes(under)[1:]))

    def test_order_and_denominator(self):
        pair3, _pair4 = find_pairs()
        rows = [
            ("a", [("s", "zulu zulu zulu words")]),
            ("b", [("s", "alpha alpha alpha words")]),
            ("c", [("s", "alpha alpha alpha words")]),
            ("d", [("s", "zulu zulu zulu words")]),
            ("n1", [("s", pair3[0])]),
            ("n2", [("s", pair3[1])]),
        ]
        for i in range(5):
            rows.append(("p%d" % i, [("s", "dear customer we regret %d" % i)]))
        det = run_rows(rows)
        got = a5_codes(det)
        phase = 0
        rank = {"a5-duplicate-exact": 0, "a5-duplicate-near": 1, "a5-template-prefix": 2}
        for code in got:
            self.assertIn(code, rank)
            self.assertGreaterEqual(rank[code], phase)
            phase = rank[code]
        self.assertEqual(got.count("a5-duplicate-exact"), 4)
        self.assertGreaterEqual(got.count("a5-duplicate-near"), 2)
        self.assertEqual(got.count("a5-template-prefix"), 5)
        self.assertEqual(hit_ids(det, "a5-duplicate-exact"), ["a", "b", "c", "d"])
        self.assertEqual(T.fingerprint([T.normalize("!")]), None)
        words = [("d0", [("s", "duplicate words here")]), ("d1", [("s", "duplicate words here")])]
        words += [("u%02d" % i, [("s", "unique words %02d xx" % i)]) for i in range(37)]
        words += [("p%d" % i, [("s", "!" * (i + 1))]) for i in range(5)]
        base_rec = rec("t", "old", [("s", V.Str("base only words here"))], 9)
        base = {(base_rec.table, base_rec.id): E.Version.full(base_rec)}
        hit = run_rows(words, base=base)
        self.assertEqual(len(hit_ids(hit, "a5-duplicate-exact")), 2)
        words.append(("u37", [("s", "unique words 37 xx")]))
        miss = run_rows(words, base=base)
        self.assertNotIn("a5-duplicate-exact", codes(miss))

    def test_capped_fingerprint_denominator_vectors(self):
        for at_threshold, expected in [(False, ["d0", "d1"]), (True, [])]:
            _, _, inp = a5_denominator_inputs(at_threshold)
            det = G.detect(inp)
            self.assertIn("a5-unverified", a5_codes(det))
            self.assertEqual(hit_ids(det, "a5-duplicate-exact"), expected)

    def test_five_thousand_exact_past_default_near_limit(self):
        ops = [ins(rec("t", "e%04d" % i, [("s", V.Str("same words here"))], 1)) for i in range(5000)]
        det = G.detect(inputs({}, local({}, ops)))
        self.assertIn(("a5", "resource-limit"), det.unverified)
        ids = hit_ids(det, "a5-duplicate-exact")
        self.assertEqual(ids, ["e%04d" % i for i in range(5000)])
        self.assertNotIn("a5-duplicate-near", codes(det))


def decodes(table, rid, fields):
    try:
        G.decode_control(V.Record(table, rid, [V.Field(n, bytes(16), v) for n, v in fields]))
        return True
    except E.E8Error:
        return False


def guard_ok(rid, fields):
    return decodes("_guard", rid, fields)


class ControlRowsT4(unittest.TestCase):
    def test_rows_round_trip(self):
        for row in [limits(), recycle(), retention(), retention(keep_last=1, keep_sealed=False, keep_since=0,
                                                                   keep_tags=False)] + [r for _k, r in RULES]:
            rid = row[1][0] if row[0] == "inv" else row[0]
            kind, back = G.decode_guard_fields(rid, G.guard_fields(row))
            self.assertEqual((kind, back), row)

    def test_grants_never_decodes(self):
        for fields in ([], [("w_small", V.Int(10000))], [("x", V.NULL)]):
            self.assertFalse(guard_ok("grants", fields))

    def test_limits_and_recycle_own_their_fields(self):
        lf = G.guard_fields(limits())
        self.assertFalse(guard_ok("limits", lf + [("min_age_days", V.Int(30))]))
        self.assertFalse(guard_ok("recycle", G.guard_fields(recycle()) + [("reserve_percent", V.Int(10))]))
        self.assertFalse(guard_ok("recycle", [("max_file_bytes", V.Int(1))] + G.guard_fields(recycle())))
        for bad in (limits(reserve_percent=101), limits(max_file_bytes=0), limits(warn_file_bytes=(4 << 30) + 1),
                    limits(emergency_bytes=(4 << 30) // 10 + 1), limits(emergency_bytes=-1)):
            self.assertFalse(guard_ok("limits", G.guard_fields(bad)), bad)
        self.assertTrue(guard_ok("limits", G.guard_fields(limits(emergency_bytes=(4 << 30) * 10 // 100))))
        self.assertFalse(guard_ok("recycle", G.guard_fields(recycle(min_bytes=-1))))

    def test_retention_keep_all_has_one_writing(self):
        for bad in (retention(keep_last=5), retention(keep_since=5), retention(keep_sealed=False),
                    retention(keep_tags=False), retention(keep_last=0, keep_since=3)):
            self.assertFalse(guard_ok("retention", G.guard_fields(bad)), bad)

    def test_rule_ids(self):
        f = G.rule_fields(RULES[0][1][1][1])
        self.assertTrue(guard_ok("inv-" + "r" * 128, f))
        for rid in ["r" * 129, "a7", "freeze", "limits", "retention_ge_window", "actors_not_anchor", ""]:
            self.assertFalse(guard_ok("inv-" + rid, f), rid)

    def test_rule_contents(self):
        def fields_of(row, **change):
            return [(n, change.get(n, v)) for n, v in G.guard_fields(row)]
        mx = RULES[5][1]
        self.assertTrue(guard_ok("inv-max-zone", fields_of(mx)))
        self.assertFalse(guard_ok("inv-max-zone", fields_of(mx, dims=V.List([V.Str("zone"), V.Str("zone")]))))
        self.assertFalse(guard_ok("inv-max-zone", fields_of(mx, max=V.Int(-1))))
        self.assertFalse(guard_ok("inv-max-zone", fields_of(mx, table=V.Str("_sessions"))))
        self.assertFalse(guard_ok("inv-max-zone", fields_of(mx, kind=V.Str("regex"))))
        mn = RULES[4][1]
        self.assertFalse(guard_ok("inv-min-zone", fields_of(mn, required=V.List(
            [V.List([V.Str("west")]), V.List([V.Str("east")])]))))
        self.assertFalse(guard_ok("inv-min-zone", fields_of(mn, required=V.List([V.List([V.Str("A secret")])]))))
        un = RULES[3][1]
        self.assertFalse(guard_ok("inv-notes-unique", fields_of(un, scope=V.List([V.Str("text")]))))
        self.assertFalse(guard_ok("inv-notes-unique", fields_of(un, scope=V.List([V.Str("lang"), V.Str("kind")]))))

    def test_directions(self):
        c = lambda a, b: G.compare_control(None if a is None else ("guard", a), None if b is None else ("guard", b))
        self.assertEqual(c(limits(), limits(max_file_bytes=8 << 30)), "capacity")
        self.assertEqual(c(limits(), limits(warn_file_bytes=1 << 30)), "capacity")
        self.assertEqual(c(limits(), limits(max_file_bytes=3 << 30)), "tightened")
        self.assertEqual(c(limits(), limits(max_file_bytes=1 << 30, warn_file_bytes=512 << 20)), "tightened")
        self.assertEqual(c(limits(), limits(max_file_bytes=3 << 30, emergency_bytes=8 << 20)), "loosened")
        self.assertEqual(c(None, limits(max_file_bytes=3 << 30)), "tightened")
        self.assertEqual(c(limits(), limits(emergency_bytes=32 << 20)), "loosened")
        self.assertEqual(c(limits(), limits(emergency_bytes=8 << 20)), "loosened")
        self.assertEqual(c(limits(), limits(reserve_percent=20, max_file_bytes=1 << 40)), "tightened")
        self.assertEqual(c(limits(), limits(reserve_percent=9)), "loosened")
        self.assertEqual(c(recycle(), recycle(min_bytes=1)), "loosened")
        self.assertEqual(c(recycle(), recycle(min_age_days=31)), "tightened")
        self.assertEqual(c(retention(), retention(keep_last=10, keep_since=30)), "loosened")
        self.assertEqual(c(retention(keep_last=10, keep_since=30), None), "tightened")
        self.assertEqual(c(None, RULES[0][1]), "tightened")
        self.assertEqual(c(RULES[0][1], None), "loosened")
        mn = lambda **kw: inv("m", "min_count", "notes", dims=["zone"], **kw)
        self.assertEqual(c(mn(min=2, required=[]), mn(min=3, required=[[V.Str("east")]])), "tightened")
        self.assertEqual(c(mn(min=2, required=[]), mn(min=3, required=[], strength="soft")), "loosened")

    def test_window(self):
        self.assertTrue(G.retention_ge_window(G.default_retention(), G.default_recycle()))
        r = retention(keep_last=1, keep_since=29)[1]
        self.assertFalse(G.retention_ge_window(r, G.default_recycle()))
        self.assertTrue(G.retention_ge_window(r, recycle(min_age_days=29)[1]))

    def test_t4_case_reasons(self):
        _base, _m, inp = t4_inputs()
        rows = {(r[0].items[0].text, r[0].items[2].items[0].text, r[0].items[2].items[2].text): r[1]
                for r in G.detect(inp).reasons()
                if r[0].items[0].text.startswith("a10-") or r[0].items[0].text == "control-row-invalid"}
        sus = suspend_rec(H(0x8A), 0x8B).id
        lift = lift_rec(H(0x8C), 0x8D).id
        want = {
            ("a10-capacity", "_guard", "limits"): "low",
            ("a10-rule-loosened", "_guard", "recycle"): "critical",
            ("a10-rule-loosened", "_guard", "retention"): "critical",
            ("control-row-invalid", "_guard", "grants"): "reject",
            ("a10-rule-tightened", "_guard", "inv-notes-unique"): "high",
            ("a10-rule-loosened", "_guard", "inv-old-min"): "critical",
            ("control-row-invalid", "_guard", "inv-retention_ge_window"): "reject",
            ("a10-rule-tightened", "_suspends", sus): "high",
            ("a10-suspend-lift", "_suspends", lift): "high",
            ("control-row-invalid", "_suspends", "zz"): "reject",
        }
        self.assertEqual(rows, want)

    def test_invalid_candidate_keeps_the_leaf(self):
        base, m, _inp = t4_inputs()
        after = G.release_controls(dict(base), m.rows, True)
        self.assertNotIn(("_guard", "grants"), after)
        self.assertNotIn(("_guard", "inv-retention_ge_window"), after)
        self.assertNotIn(("_guard", "inv-old-min"), after)
        cfg = G.config_from_effective(after)
        self.assertEqual(cfg.limits["max_file_bytes"], 8 << 30)
        self.assertEqual(sorted(cfg.rules), ["notes-unique"])
        self.assertTrue(cfg.retention_ge_window())


# ---------------------------------------------------------------- 整合：凍結列、_suspends、off
FK = ("_guard", "freeze")
ROLE_OF_SEED = {1: "owner", 2: "maintainer", 3: "automation", 4: "release"}
ROLES = {EV.public(EV.seed(s)): r for s, r in ROLE_OF_SEED.items()}


def frozen_rec(epoch, signer=1, good=True, seed=0x40, key=None, sig=None):
    """真金鑰簽的凍結列；good=False 簽別的原文。key／sig 給了就照給的位元組（不檢查）。"""
    s = EV.seed(signer)
    msg = E.freeze_signing_message("ops-halt", epoch) if good else b"another message"
    body = (True, epoch, "ops-halt", (key or EV.public(s), sig or EV.sshsig_sign(s, msg)))
    return guard_rec("freeze", ("freeze", body), seed)


def open_rec(epoch, seed=0x41):
    return guard_rec("freeze", ("freeze", (False, epoch, None, None)), seed)


def step_of(controls, ops):
    base = dict(controls)
    m = local(base, ops)
    return G.detect(inputs(base, m, controls=controls, roles=ROLES.get))


def put(controls, key, version):
    return (E.op_replace if key in controls else E.op_insert)(key, version)


def reasons_on(det, table):
    """(代碼, 目標) → 原始嚴重度，只取表為 table 的理由列。"""
    out = {}
    for r in det.reasons():
        t, _dims, target = r[0].items[2].items
        if isinstance(t, V.Str) and t.text == table:
            out[(r[0].items[0].text, target.text if isinstance(target, V.Str) else None)] = r[1]
    return out


class E8IntegrationN64(unittest.TestCase):
    def test_freeze_row_is_judged_against_the_effective_leaf(self):
        open2 = {FK: E.Version.full(open_rec(2))}
        legal = step_of(open2, [put(open2, FK, E.Version.full(frozen_rec(2, signer=3)))])
        self.assertEqual(reasons_on(legal, "_guard"), {})
        # 只有本步的工作階段標頭被 A1 計入（1）；凍結列被拿掉，不再加 5。
        self.assertEqual(legal.trust["a1_score"], 1)
        direct = {("guard-freeze-direct", "freeze"): "reject"}
        for bad in (frozen_rec(2, signer=3, good=False), frozen_rec(2, signer=4), open_rec(1)):
            det = step_of(open2, [put(open2, FK, E.Version.full(bad))])
            self.assertEqual(reasons_on(det, "_guard"), direct)
            self.assertEqual(det.trust["a1_score"], 6)
        # 以下只看目標是凍結列的理由（刪除或讀不到時 _guard 表另有 a2-group-zeroed）。
        on_freeze = lambda d: {k: v for k, v in reasons_on(d, "_guard").items() if k[1] == "freeze"}
        self.assertEqual(on_freeze(step_of(open2, [E.op_delete(FK)])), direct)
        frozen2 = {FK: E.Version.full(frozen_rec(2))}
        det = step_of(frozen2, [put(frozen2, FK, E.Version.full(open_rec(3)))])
        self.assertEqual(on_freeze(det), {("a10-unfreeze", "freeze"): "critical"})
        badkey = frozen_rec(2, key=b"\x61" * 31, sig=bytes(64))
        det = step_of(open2, [put(open2, FK, E.Version.full(badkey))])
        self.assertEqual(on_freeze(det), {("control-row-invalid", "freeze"): "reject"})
        det = step_of(open2, [put(open2, FK, E.Version.masked(H(5)))])
        self.assertEqual(on_freeze(det), {("a10-unverified", "freeze"): "low"})

    def test_freeze_decoding_checks_the_e4_sig_shape(self):
        pk = EV.public(EV.seed(1))
        for key, sig in ((b"\x61" * 31, bytes(64)), (pk, bytes(63)), (pk, bytes(512))):
            bad = frozen_rec(2, key=key, sig=sig)
            with self.assertRaises(E.E8Error):
                G.decode_control(bad)
            with self.assertRaises(E.E8Error):
                G.config_from_effective({FK: E.Version.full(bad)})
            # 有效葉解不開或讀不到：整步 Invalid。
            for leaf in (E.Version.full(bad), E.Version.masked(H(4))):
                m = local({}, [ins(open_rec(3))])
                inp = inputs({}, m)
                inp["controls"] = {FK: leaf}
                with self.assertRaises(E.E8Error):
                    G.detect(inp)
        G.decode_control(frozen_rec(2))

    def test_a_legal_freeze_does_not_exempt_another_guard_row(self):
        controls = {("_guard", "detectors"): E.Version.full(guard_rec("detectors", detectors(a7_loss=50), 0x42)),
                    FK: E.Version.full(open_rec(2))}
        ops = [E.op_replace(("_guard", "detectors"), E.Version.full(guard_rec("detectors", detectors(a7_loss=500), 0x43))),
               put(controls, FK, E.Version.full(frozen_rec(2, signer=3)))]
        self.assertEqual(reasons_on(step_of(controls, ops), "_guard"), {("a10-rule-loosened", "detectors"): "critical"})

    def test_suspends_change_and_delete_are_append_only(self):
        sus = suspend_rec(H(0x61), 1)
        base = {("_suspends", sus.id): E.Version.full(sus)}
        # 同一列換掉欄位 nonce：內容仍是同一筆 Suspend，但已是改寫。
        other = V.Record(sus.table, sus.id, [V.Field(f.name, bytes([9]) * 16, f.value) for f in sus.fields])
        for op in (E.op_delete(("_suspends", sus.id)), E.op_replace(("_suspends", sus.id), E.Version.full(other))):
            det = step_of(base, [op])
            got = {k: v for k, v in reasons_on(det, "_suspends").items() if k[0] == "append-only" or k[0].startswith("a10-")}
            self.assertEqual(got, {("append-only", None): "reject"})

    def test_a10_off_keeps_unfreeze_and_suspend_lift(self):
        off = guard_rec("detectors", detectors(off=["a10"]), 0x44)
        frozen2 = {("_guard", "detectors"): E.Version.full(off), FK: E.Version.full(frozen_rec(2))}
        det = step_of(frozen2, [put(frozen2, FK, E.Version.full(open_rec(3)))])
        self.assertEqual(det.disabled, ["a10"])
        a10 = lambda d: {k: v for k, v in reasons_on(d, "_guard").items() if k[0].startswith("a10-")}
        self.assertEqual(a10(det), {("a10-unfreeze", "freeze"): "critical"})
        sus = suspend_rec(H(0x63), 3)
        lift = lift_rec(bytes.fromhex(sus.id), 4)
        controls = {("_guard", "detectors"): E.Version.full(off)}
        det = step_of(controls, [ins(sus), ins(lift)])
        got = {k: v for k, v in reasons_on(det, "_suspends").items() if k[0].startswith("a10-")}
        self.assertEqual(got, {("a10-suspend-lift", lift.id): "high"})


class Vectors(unittest.TestCase):
    def test_file_matches(self):
        with open(VECTORS_PATH, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["vectors"], vectors_payload())
        self.assertEqual(doc["control_vectors"], control_vectors_payload())


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--emit":
        doc = {"note": NOTE, "vectors": vectors_payload(), "control_vectors": control_vectors_payload()}
        sys.stdout.write(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        return 0
    unittest.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
