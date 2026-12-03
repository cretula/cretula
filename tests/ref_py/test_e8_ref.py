# -*- coding: utf-8 -*-
"""test_e8_ref.py -- e8_ref.py 的 unittest。

向量是這份參考自己算出的固定輸入 → 十六進位，不是 Rust 黃金向量。
重產：python3 test_e8_ref.py --emit > e8_vectors.json
"""

from __future__ import annotations

import json
import os
import unittest

import e8_ref as E
import cretula_ref as V
import names
import prolly_ref as P
import systables_ref as S

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_PATH = os.path.join(HERE, "e8_vectors.json")
NOTE = (
    "e8_ref.py 的回歸向量（本參考實作算出，非 Rust 黃金向量）。"
    "雜湊與原文是小寫十六進位。record_len 與 budget_bytes 是十進位整數。"
    "固定輸入在 test_e8_ref.py 的 vectors_payload()。網域是 cretula/v1。"
)


def H(byte):
    return bytes([byte]) * 32


SESS = H(0xAB)
SESS2 = H(0xCD)
# op（revert、P 空、revert-sessions、分批參數版本 1）的 CE。
REVERT_BATCH_OP_HEX = "0804046b696e64050672657665727406706172616d73070005656e747279050f7265766572742d73657373696f6e7304617267730704030207020620abababababababababababababababababababababababababababababababab0620cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd07020702050141050132070205016205013101"
H11 = H(0x11)
H22 = H(0x22)
H44 = H(0x44)
H45 = H(0x45)
H46 = H(0x46)
H47 = H(0x47)
H48 = H(0x48)
H49 = H(0x49)
DB = H(0x33)
VIEW = H(0x32)
SIG = (H(0x51), H(0x52) + H(0x53))


def hx(raw):
    text = bytes(raw).hex()
    if text != text.lower() or not text:
        raise AssertionError("hex")
    return text


def work_sorted_rows():
    return [
        E.Change("b", "a", None, H11),
        E.Change("A", "z", H22, None),
    ]


def work_filtered_rows():
    return [
        E.Change("_reports", "r1", None, H46),
        E.Change("_claims", "c-ok", None, H45, "confirm"),
        E.Change("_claims", "c-mask", None, H44, None),
        E.Change("places", "p", H11, H11),
        E.Change("places", "q", None, H47),
        E.Change("_claims", "c-edit", H48, H49, "confirm"),
    ]


def work_filtered_kept():
    return [
        E.Change("_claims", "c-mask", None, H44, None),
        E.Change("places", "q", None, H47),
        E.Change("_claims", "c-edit", H48, H49, "confirm"),
    ]


def revert_pairs():
    return [
        (SESS2, SESS),
        (SESS, SESS2),
        (SESS, SESS),
        (SESS2, SESS2),
    ]


def revert_sessions():
    return E.collect_revert_sessions(revert_pairs(), SESS)


def minimal_report():
    digest = E.change_digest("work", [])
    op = E.build_op("work", None, "commit")
    return E.build_report(
        op,
        SESS,
        "owner",
        "",
        E.build_policy(None, None, None),
        VIEW,
        digest,
        DB,
    )


def report_with_reason():
    digest = E.change_digest("work", work_sorted_rows())
    op = E.build_op("work", None, "commit")
    inst = E.reason_instance("a1-group-churn", "places", ("gb", None))
    reasons = [(inst, "low", "none", "low", 2, [("places", "p1", None), ("places", "p1", "name")])]
    groups = [("places", ("gb", None), 4, 1, 1, 0, 0, 5)]
    return E.build_report(
        op,
        SESS,
        "owner",
        "ticket-1",
        E.build_policy(H(0x61), None, H(0x62)),
        VIEW,
        digest,
        DB,
        groups=groups,
        reasons=reasons,
        verdict=("confirm", "low"),
    )


ANCHOR = H(0x90)
VALID_MS = 1_700_000_000_000


def guard_rows_original():
    return [("freeze", H(0x71)), ("limits", H(0x73))]


def guard_leaves_kept():
    """limits 的候選 H(0x73) 被保留，葉仍是 H(0x72)。"""
    return [("limits", H(0x72)), ("freeze", H(0x71))]


def actors_leaves():
    return [("kim", H(0x75)), ("lee", H(0x74))]


def projected_report(guard, policy, schema, actors):
    return E.build_report(
        E.build_op("work", None, "commit"),
        SESS,
        "owner",
        "",
        E.projected_policy(guard, policy, schema),
        E.projected_trust_view(ANCHOR, actors),
        E.change_digest("work", []),
        DB,
    )


def full_report(shuffle=False):
    """22 鍵、每個內層都不空的固定本文。shuffle 只打亂上游輸入的次序。"""

    def order(items):
        items = list(items)
        return list(reversed(items)) if shuffle else items

    sessions = revert_sessions()
    digest = E.change_digest("revert", order(work_sorted_rows()), order(sessions))
    op = E.build_op(
        "revert",
        order(sessions),
        "restore-at",
        (VALID_MS, order([("b", "1"), ("A", "2"), ("b", "1")])),
    )
    churn = E.reason_instance("a1-group-churn", "places", ("gb", None))
    blast = E.reason_instance("a1-blast-radius")
    nonce = E.reason_instance("nonce-reissue", "places")
    reasons = [
        (churn, "low", "low", "low", 3, order([("places", "p2", None), ("places", "p1", None)])),
        (blast, "high", "none", "high", 2, order([("z", "m", None), ("aa", "m", "name")])),
        (nonce, "reject", "reject", "reject", 1, [("places", "p9", None)]),
    ]
    groups = [
        ("places", ("gb", None), 4, 1, 1, 0, 0, 5),
        ("places", None, 0, 0, 1, 0, 0, 0),
        ("places", (), 2, 0, 0, 1, 0, 1),
        ("places", (None,), 1, 0, 0, 0, 1, 2),
        ("_sessions", (), 7, 1, 0, 0, 0, 8),
    ]
    key1 = E.violation_key(["t", "r1"])
    key2 = E.violation_key(["t", "r2"])
    return E.build_report(
        op,
        SESS,
        "owner",
        "ticket-9",
        E.build_policy(H(0x61), H(0x63), H(0x62)),
        VIEW,
        digest,
        DB,
        groups=order(groups),
        fields=order([("places", "name", 10, 1, 0, 2), ("places", "addr", 10, 0, 1, 0)]),
        trust=E.build_trust(
            loss_weight=12,
            records_dropped=order([(3, 1, 2), (2, 0, 1), (3, 1, 1), (4, 2, 0)]),
            audits_invalidated=1,
            claims_gained=2,
            claims_lost=3,
            a1_score=4000,
        ),
        export=order([("public-csv", 100, 90, "exact", 2), ("api", 5, 5, "estimate", 1)]),
        grant=E.build_grant(H(0x81), "ok", [1, 2, 3, 0, 0], [2, 3, 4, 0, 0], [10, 10, 10, 1, 50]),
        drift=E.build_drift(H(0x82), order([("places", ("gb", None), 100, 7), ("places", None, 0, 1)])),
        rate=E.build_rate(4500, order([(VALID_MS - 10_000, 500), (VALID_MS - 20_000, 1000)])),
        invariants=order([("uniq-name", "violated", 25, order([(key2, 1), (key1, 2)])), ("count-min", "ok", 0, [])]),
        reasons=order(reasons),
        unverified=order([("a5", "no-index"), ("a2", "masked-input"), ("a5", "no-index")]),
        disabled=order(["a2", "a10", "a2"]),
        verdict=("confirm", "high"),
        budget=(3, 184),
    )


def confirm_claims():
    report = E.report_hash(E.report_body_bytes(minimal_report()))
    blast_key = E.reason_key(E.reason_instance("a1-blast-radius"))
    bounds = [(E.bound_key(None, "loss_weight"), 5)]
    out = {}
    for name, expires in (("open", None), ("expires", VALID_MS + E.HOUR_MS)):
        body = E.confirm_body_map(expires, bounds, "low", [blast_key], report)
        out[name] = E.confirm_claim_value(E.change_digest("work", []), "owner", VALID_MS, SESS, body)
    return out


# ---------------------------------------------------------------- 測試夾具（與 tests/e8_t1b.rs 同步）

T1B_MS = 1_700_000_000_000
DIMS = {"places": ["region"]}


def nonce_seq(seed):
    """計畫定死的 nonce：第 i 個是 15 個 seed 再接 i。"""
    counter = [0]

    def take():
        index = counter[0]
        counter[0] += 1
        return bytes([seed]) * 15 + bytes([index])

    return take


def rec(table, rid, pairs, seed):
    take = nonce_seq(seed)
    return V.Record(table, rid, [V.Field(name, take(), E._as_value(value)) for name, value in pairs])


def full(table, rid, pairs, seed):
    return E.Version.full(rec(table, rid, pairs, seed))


def header(actor, ref, seed, kind="work", touched=(), deletes=()):
    session = S.Session(
        actor=actor,
        parent=None,
        kind=kind,
        grant=None,
        instruction_ref=ref,
        instruction_hash=H(0x01),
        tool="cli",
        proposal_hash=None,
        scope=None,
        touched=list(touched),
        deletes=[S.Deletion(t, i, r) for t, i, r in deletes],
        started_ms=T1B_MS,
    )
    return session.to_record(nonce_seq(seed))


def header_a():
    return header("kim", "ticket-1", 0xA0, touched=[("places", "p1"), ("places", "p6")], deletes=[("places", "p2", "mistake")])


def header_b():
    return header("lee", "ticket-2", 0xB0, touched=[("places", "p3")])


def header_r():
    return header("kim", "undo", 0xC0, kind="revert")


def ins(record):
    return E.op_insert((record.table, record.id), E.Version.full(record))


def sid(record):
    return bytes.fromhex(record.id)


def t1b_base():
    rows = {}
    for rid, region, name, seed in (
        ("p1", "east", "a", 0x01),
        ("p2", "east", "b", 0x02),
        ("p3", "east", "c", 0x03),
        ("p4", "west", "d", 0x04),
    ):
        rows[("places", rid)] = full("places", rid, [("region", region), ("name", name)], seed)
    rows[("places", "p5")] = E.Version.masked(H(0x55))
    return rows


def move_p1():
    return E.op_patch(("places", "p1"), [V.Field("region", bytes([0x11]) * 16, V.Str("west"))])


def rename_p3():
    return E.op_patch(("places", "p3"), [V.Field("name", bytes([0x13]) * 16, V.Str("cc"))])


def replay_ops(swap=False):
    heads = [ins(header_a()), ins(header_b())]
    if swap:
        heads.reverse()
    return heads + [
        move_p1(),
        ins(rec("places", "p6", [("region", "east"), ("name", "f")], 0x16)),
        E.op_delete(("places", "p2")),
        rename_p3(),
        E.op_delete(("places", "p5")),
        ins(rec("places", "p7", [("region", "north"), ("name", "g")], 0x17)),
    ]


def confirm_ops(with_confirm):
    ops = [ins(header_a())]
    if with_confirm:
        ops.append(ins(rec("_claims", "c-ok", [("kind", "confirm"), ("body", "x")], 0x21)))
        ops.append(ins(rec("_reports", "r1", [("body", b"\x01")], 0x22)))
    ops.append(E.op_insert(("_claims", "c-mask"), E.Version.masked(H(0x44))))
    ops.append(rename_p3())
    return ops


def revert_ops():
    head = header_r()
    revert = S.Revert(H(0x77), sid(head), "mistake").to_record(nonce_seq(0xD0))
    return [
        ins(head),
        ins(revert),
        E.op_insert(("_reverts", "66" * 32), E.Version.masked(H(0x66))),
    ]


def budget_base():
    return {
        ("t", "r2"): full("t", "r2", [("a", "y")], 0x32),
        ("t", "r3"): full("t", "r3", [("a", "z")], 0x33),
    }


def budget_ops():
    return [
        ins(header_a()),
        ins(rec("t", "r1", [("a", "x")], 0x31)),
        E.op_replace(("t", "r2"), full("t", "r2", [("a", "y" * 126)], 0x34)),
        E.op_delete(("t", "r3")),
    ]


def replay_report_body(m, base):
    session, actor, ref, kind, _synthetic = m.nominal
    return E.report_body_bytes(E.build_report(
        E.build_op(kind, None, "replay"),
        session,
        actor,
        ref,
        E.build_policy(None, None, None),
        VIEW,
        m.change_digest(),
        DB,
        groups=E.count_groups(m, base, DIMS),
        budget=m.budget(),
    ))


def put_back(base):
    """標頭 A 在鏈上出現過（被刪後本步放回）：不宣告。"""
    return E.materialize(base, [ins(header_a()), move_p1()], ("replay", T1B_MS, {header_a().id}))


def t1b_vectors():
    base = t1b_base()
    replay = E.materialize(base, replay_ops(), ("replay", T1B_MS))
    groups = E.count_groups(replay, base, DIMS)
    objects, nbytes = replay.budget()
    digest = replay.change_digest()
    session, actor, ref, kind, _synthetic = replay.nominal
    report = E.build_report(
        E.build_op(kind, None, "replay"),
        session,
        actor,
        ref,
        E.build_policy(None, None, None),
        VIEW,
        digest,
        DB,
        groups=groups,
        budget=(objects, nbytes),
    )
    synthetic = S.Session.unattributed([("places", "p7")], [("places", "p5")], T1B_MS)
    move = E.materialize(base, [ins(header_a()), move_p1()], ("local", sid(header_a())))
    confirm = E.materialize(base, confirm_ops(True), ("local", sid(header_a())))
    revert = E.materialize({}, revert_ops(), ("local", sid(header_r())))
    spent = E.materialize(budget_base(), budget_ops(), ("local", sid(header_a())))
    data_rows = [row for row in spent.rows if row[0] == "t"]
    full_objects, full_bytes = spent.budget()
    replay_confirm = E.materialize(base, confirm_ops(True), ("replay", T1B_MS))
    return {
        "replay_confirm_digest": hx(replay_confirm.change_digest()),
        "replay_confirm_report": hx(E.report_hash(replay_report_body(replay_confirm, base))),
        "replay_put_back_digest": hx(put_back(base).change_digest()),
        "replay_digest": hx(digest),
        "replay_nominal": hx(session),
        "replay_synthetic": synthetic.id().hex(),
        "replay_groups": hx(V.ce_encode(E.build_groups(groups))),
        "replay_budget_objects": objects,
        "replay_budget_bytes": nbytes,
        "replay_report": hx(E.report_hash(E.report_body_bytes(report))),
        "local_move_digest": hx(move.change_digest()),
        "local_move_groups": hx(V.ce_encode(E.build_groups(E.count_groups(move, base, DIMS)))),
        "local_confirm_digest": hx(confirm.change_digest()),
        "local_confirm_groups": hx(V.ce_encode(E.build_groups(E.count_groups(confirm, base, DIMS)))),
        "local_confirm_budget_bytes": confirm.budget()[1],
        "revert_digest": hx(revert.change_digest()),
        "revert_params": hx(E.op_params_hash("revert", revert.revert_sessions)),
        "budget_data_bytes": E.budget_of(data_rows)[1],
        "budget_full_objects": full_objects,
        "budget_full_bytes": full_bytes,
    }


def vectors_payload():
    work_empty = V.ce_encode(E.change_map("work", []))
    claims = confirm_claims()
    full = E.report_body_bytes(full_report())
    no_leaf = E.report_body_bytes(projected_report([], [], [], []))
    blast = E.reason_instance("a1-blast-radius")
    churn = E.reason_instance("a1-group-churn", "places", ("gb", None))
    minimal = E.report_body_bytes(minimal_report())
    with_reason = E.report_body_bytes(report_with_reason())
    body = E.confirm_body_map(
        1000,
        [(E.bound_key(None, "loss_weight"), 5)],
        "low",
        [E.reason_key(blast)],
        E.report_hash(minimal),
    )
    frozen = E.freeze_row(True, 7, "ops-halt", SIG)
    return {
        "change_digest": {
            "work_empty": hx(E.change_digest("work", [])),
            "migration_empty": hx(E.change_digest("migration", [])),
            "maintenance_empty": hx(E.change_digest("maintenance", [])),
            "revert_empty": hx(E.change_digest("revert", [])),
            "revert_two_sessions": hx(E.change_digest("revert", work_sorted_rows(), revert_sessions())),
            "work_sorted": hx(E.change_digest("work", work_sorted_rows())),
            "work_filtered": hx(E.change_digest("work", work_filtered_rows())),
        },
        "op_params": {
            "null": hx(E.op_params_hash("work", ())),
            "empty_list": hx(E.op_params_hash("revert", ())),
            "two_sessions": hx(E.op_params_hash("revert", revert_sessions())),
        },
        "report_hash": {
            "minimal": hx(E.report_hash(minimal)),
            "with_reason": hx(E.report_hash(with_reason)),
            "full": hx(E.report_hash(full)),
            "projected_no_candidate": hx(E.report_hash(E.report_body_bytes(projected_report(
                guard_rows_original(), [("p", H(0x76))], [], actors_leaves())))),
            "projected_kept": hx(E.report_hash(E.report_body_bytes(projected_report(
                guard_leaves_kept(), [("p", H(0x76))], [], actors_leaves())))),
            "projected_no_leaf": hx(E.report_hash(no_leaf)),
        },
        "projection": {
            "guard_original": hx(E.projected_root(guard_rows_original())),
            "guard_kept": hx(E.projected_root(guard_leaves_kept())),
            "trust_view_actors": hx(E.projected_trust_view(ANCHOR, actors_leaves())),
            "trust_view_no_leaf": hx(E.projected_trust_view(ANCHOR, [])),
        },
        "confirm_claim": {
            "open_id": hx(E.claim_id(claims["open"])),
            "open_message": hx(E.claim_signing_message(claims["open"])),
            "expires_id": hx(E.claim_id(claims["expires"])),
            "expires_message": hx(E.claim_signing_message(claims["expires"])),
        },
        "reason_key": {
            "blast": hx(E.reason_key(blast)),
            "group_churn": hx(E.reason_key(churn)),
            "canary": hx(E.reason_instance("a9-canary", "_canary", target="c1") and E.reason_key(E.reason_instance("a9-canary", "_canary", target="c1"))),
            "anchor": hx(E.reason_key(E.reason_instance("a10-trust-anchor", target="trust/anchor.vtx"))),
            "actor": hx(E.reason_key(E.reason_instance("a14-rate", target="owner"))),
            "nonce_reissue": hx(E.reason_key(E.reason_instance("nonce-reissue", "places"))),
        },
        "bound_key": {
            "loss_weight": hx(E.bound_key(None, "loss_weight")),
            "records_dropped": hx(E.bound_key(None, "records_dropped")),
            "audits_invalidated": hx(E.bound_key(None, "audits_invalidated")),
            "export_bytes": hx(E.bound_key(None, "export_bytes")),
            "inserted": hx(E.bound_key(("places", ("gb", None)), "inserted")),
            "changed": hx(E.bound_key(("places", ("gb", None)), "changed")),
            "removed": hx(E.bound_key(("places", ("gb", None)), "removed")),
            "moved_in": hx(E.bound_key(("places", ("gb", None)), "moved_in")),
            "removed_unknown_group": hx(E.bound_key(("t", None), "removed")),
            "removed_empty_dims": hx(E.bound_key(("t", ()), "removed")),
            "removed_null_dim": hx(E.bound_key(("t", (None,)), "removed")),
        },
        "bytes": {
            "change_map_head": hx(E.CHANGE_MAP_HEAD),
            "change_map_work_empty": hx(work_empty),
            "reason_blast": hx(V.ce_encode(blast)),
            "reason_group": hx(V.ce_encode(churn)),
            "freeze_row": hx(V.ce_encode(frozen)),
            "freeze_message_ops_halt_7": hx(E.freeze_signing_message("ops-halt", 7)),
            "confirm_body": hx(V.ce_encode(body)),
            "report_minimal": hx(minimal),
            "samples_aa_before_z": hx(V.ce_encode(V.List(E._sample_rows([
                ("z", "m", None),
                ("aa", "m", "name"),
            ])))),
            "change_map_work_sorted": hx(V.ce_encode(E.change_map("work", work_sorted_rows()))),
            "op_params_two_sessions": hx(V.ce_encode(E.op_params_value("revert", revert_sessions()))),
            "bound_removed_unknown_group": hx(V.ce_encode(V.List([E.group_value("t", None), V.Str("removed")]))),
            "inv_instance_t_r1": hx(V.ce_encode(V.List([V.Str("t"), V.Str("r1")]))),
            "report_full": hx(full),
            "report_projected_no_leaf": hx(no_leaf),
            "confirm_claim_open": hx(V.ce_encode(claims["open"])),
            "confirm_claim_expires": hx(V.ce_encode(claims["expires"])),
        },
        "inv_instance": {
            "t_r1": hx(E.inv_instance_key(["t", "r1"])),
        },
        "record_len": {
            "str1": E.record_len("t", "r1", [("a", "x")]),
            "str125": E.record_len("t", "r1", [("a", "x" * 125)]),
            "str126": E.record_len("t", "r1", [("a", "x" * 126)]),
            "str1048576": E.record_len("t", "r1", [("a", "x" * 1048576)]),
        },
        "budget_bytes": {
            "three_rows": E.budget_bytes([
                ("t", "r1", [("a", "x")]),
                ("t", "r2", [("a", "y" * 126)]),
                ("t", "r3", None),
            ]),
        },
        "closed_table": E.closed_table_rows(),
        "materialize": t1b_vectors(),
    }


def _leaf_count(node):
    if isinstance(node, dict):
        return sum(_leaf_count(value) for value in node.values())
    return 1


class TestVectors(unittest.TestCase):
    def test_locked_file(self):
        with open(VECTORS_PATH, "rb") as handle:
            raw = handle.read()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", raw)
        doc = json.loads(raw.decode("utf-8"))
        self.assertEqual(doc["vectors"], vectors_payload())
        self.assertEqual(_leaf_count(doc["vectors"]), 64 + 89 + 20)
        self.assertEqual(len(doc["vectors"]["closed_table"]), 89)
        self.assertEqual(len(doc["vectors"]["materialize"]), 20)


class TestChangeDigest(unittest.TestCase):
    def test_head_and_four_keys(self):
        encoded = V.ce_encode(E.change_map("work", []))
        self.assertTrue(encoded.startswith(E.CHANGE_MAP_HEAD))
        self.assertEqual(E.CHANGE_MAP_HEAD.hex(), "08040776657273696f6e0302")
        mapping = E.change_map("maintenance", work_sorted_rows())
        self.assertEqual([key for key, _value in mapping.entries], ["version", "op_kind", "op_params", "changes"])
        self.assertEqual(mapping.entries[0][1].value, 1)
        self.assertEqual(mapping.entries[1][1].text, "maintenance")
        self.assertEqual(len(mapping.entries[2][1].data), 32)

    def test_sorts_by_utf8(self):
        forward = E.change_digest("work", work_sorted_rows())
        backward = E.change_digest("work", list(reversed(work_sorted_rows())))
        self.assertEqual(forward, backward)
        changes = E.change_map("work", list(reversed(work_sorted_rows()))).entries[3][1]
        self.assertEqual(changes.items[0].items[0].text, "A")
        self.assertEqual(changes.items[1].items[0].text, "b")

    def test_drops_same_hash_reports_and_confirm_inserts(self):
        self.assertEqual(
            E.change_digest("work", work_filtered_rows()),
            E.change_digest("work", work_filtered_kept()),
        )
        kept = E.normalize_changes(work_filtered_rows())
        self.assertEqual([(row.table, row.id) for row in kept], [("_claims", "c-edit"), ("_claims", "c-mask"), ("places", "q")])

    def test_revert_params_sorted_unique_and_not_null(self):
        sessions = revert_sessions()
        # 收集保持出現順序；排序去重在 P。
        self.assertEqual(sessions, [SESS2, SESS])
        self.assertNotEqual(E.op_params_hash("work", ()), E.op_params_hash("revert", ()))
        params = E.op_params_value("revert", [SESS2, SESS, SESS])
        self.assertEqual([item.data for item in params.items], [SESS, SESS2])
        mapping = E.change_map("revert", [], sessions)
        self.assertEqual(
            mapping.entries[2][1].data,
            E.sha256(E.DOM_CHANGE_PARAMS + V.ce_encode(params)),
        )

    def test_rejects(self):
        with self.assertRaises(E.E8Error) as ctx:
            E.change_digest("unattributed", [])
        self.assertEqual(ctx.exception.kind, "Invalid")
        with self.assertRaises(E.E8Error):
            E.change_digest("work", [E.Change("t", "a", None, H11), E.Change("t", "a", None, H22)])
        with self.assertRaises(E.E8Error):
            E.op_params_value("work", [SESS])


class TestReport(unittest.TestCase):
    def test_twenty_two_keys_and_id(self):
        body = E.report_body_bytes(minimal_report())
        parsed = E.parse_report(body)
        self.assertEqual([key for key, _value in parsed.entries], list(E.REPORT_KEYS))
        self.assertEqual(len(E.REPORT_KEYS), 22)
        self.assertEqual(E.report_id(body), E.report_hash(body).hex())
        self.assertIs(dict(parsed.entries)["roots"].entries[1][1], V.NULL)
        self.assertEqual(dict(parsed.entries)["version"].value, 1)

    def test_revert_batch_args(self):
        """分批參數版本 1；位元組與 tests/d2_6_revert.rs 的 REVERT_BATCH_OP_HEX 相同。"""
        op = E.build_op("revert", [], "revert-sessions", (1, [SESS2, SESS], [("b", "1"), ("A", "2")], False))
        self.assertEqual(V.ce_encode(op).hex(), REVERT_BATCH_OP_HEX)
        self.assertEqual(V.ce_encode(E._rebuild_op(op)), V.ce_encode(op))
        whole = E.build_op("revert", [SESS], "revert-sessions")
        self.assertIs(whole.entries[3][1], V.NULL)
        for bad in (
            (2, [SESS], [("t", "i")], True),
            (1, [SESS, SESS], [("t", "i")], True),
            (1, [SESS], [], True),
            (1, [SESS], [("t", "i"), ("t", "i")], True),
            (1, [SESS], [("t", "i")], 1),
        ):
            with self.assertRaises(E.E8Error):
                E.build_op("revert", [], "revert-sessions", bad)

    def test_op_carries_params_not_the_hash(self):
        sessions = revert_sessions()
        op = E.build_op("revert", [SESS2, SESS, SESS], "restore-at", (10, [("b", "1"), ("A", "2")]))
        self.assertEqual(op.entries[1][1].items[0].data, SESS)
        keys = op.entries[3][1].items[1]
        self.assertEqual(keys.items[0].items[0].text, "A")
        digest = E.change_digest("revert", [], sessions)
        report = E.build_report(
            E.build_op("revert", sessions, "commit"),
            SESS,
            "owner",
            "",
            E.build_policy(None, None, None),
            VIEW,
            digest,
            DB,
        )
        params = dict(report.entries)["op"].entries[1][1]
        op_hash = dict(report.entries)["change_digest"].data
        mapping = E.change_map("revert", [], sessions)
        self.assertEqual(op_hash, E.sha256(E.DOM_CHANGE + V.ce_encode(mapping)))
        self.assertEqual(
            mapping.entries[2][1].data,
            E.sha256(E.DOM_CHANGE_PARAMS + V.ce_encode(params)),
        )

    def test_unparseable_and_bad_code(self):
        body = bytearray(E.report_body_bytes(minimal_report()))
        body[0] = 0x00
        with self.assertRaises(E.E8Error) as ctx:
            E.parse_report(bytes(body))
        self.assertEqual(ctx.exception.kind, "Invalid")
        with self.assertRaises(E.E8Error) as ctx:
            E.load_report_record("00" * 32, bytes(body))
        self.assertEqual(ctx.exception.kind, "Unparseable")
        parsed = E.parse_report(E.report_body_bytes(minimal_report()))
        entries = list(parsed.entries)
        entries[0] = ("version", V.Int(2))
        bad = V.ce_encode(V.Map(entries))
        with self.assertRaises(E.E8Error) as ctx:
            E.parse_report(bad)
        self.assertEqual(ctx.exception.kind, "Invalid")
        good = E.report_body_bytes(minimal_report())
        with self.assertRaises(E.E8Error) as ctx:
            E.load_report_record("11" * 32, good)
        self.assertEqual(ctx.exception.kind, "Unparseable")
        fake = V.List([V.Str("nope"), V.Int(1), V.List([V.NULL, V.NULL, V.NULL])])
        with self.assertRaises(E.E8Error) as ctx:
            E.parse_reason_instance(fake)
        self.assertEqual(ctx.exception.kind, "Invalid")

    def test_sample_ladder(self):
        self.assertEqual(E.REPORT_MAX_BYTES, 4 * 1024 * 1024)
        inst = E.reason_instance("a3-fields-cleared", "places", target="name")
        samples = [("places", "p1", "f%d%s" % (i, "x" * 40)) for i in range(20)]
        report = E.build_report(
            E.build_op("work", None, "commit"),
            SESS,
            "owner",
            "",
            E.build_policy(None, None, None),
            VIEW,
            E.change_digest("work", []),
            DB,
            reasons=[(inst, "low", "low", "low", 20, samples)],
        )
        full = E.report_body_bytes(report, max_bytes=10 ** 9)
        shrunk = E.report_body_bytes(report, max_bytes=len(full) - 1)
        self.assertLess(len(shrunk), len(full))
        row = dict(E.parse_report(shrunk).entries)["reasons"].items[0]
        self.assertEqual(row.items[6].value, 20)
        self.assertEqual(len(row.items[7].items), 5)
        huge = E.build_report(
            E.build_op("work", None, "commit"),
            SESS,
            "owner",
            "z" * 500,
            E.build_policy(None, None, None),
            VIEW,
            E.change_digest("work", []),
            DB,
        )
        with self.assertRaises(E.E8Error) as ctx:
            E.report_body_bytes(huge, max_bytes=80)
        self.assertEqual(ctx.exception.kind, "Limit")
        with self.assertRaises(E.E8Error):
            E.build_reasons([(inst, "low", "low", "low", 1, [("places", "p1", "f%d" % i) for i in range(21)])])

    def test_levels_and_entry(self):
        with self.assertRaises(E.E8Error):
            E.build_roots(DB, levels=[])
        with self.assertRaises(E.E8Error):
            E.build_op("work", None, "nope")


class TestReasonsAndBounds(unittest.TestCase):
    def test_closed_table(self):
        self.assertEqual(len(E.CONFIRMABLE), 52)
        self.assertEqual(len(E.UNCONFIRMABLE), 37)
        self.assertEqual(len(E.METRICS), 8)
        self.assertNotIn("proposal", E.CODES)
        self.assertNotIn("confirmation-expired", E.CODES)
        self.assertNotIn("blast-radius", E.CODES)
        self.assertTrue(E.is_confirmable("a1-blast-radius"))
        self.assertFalse(E.is_confirmable("nonce-reissue"))
        self.assertEqual(E.detector_label("a10-unfreeze"), "A10")
        self.assertEqual(E.detector_label("a2-sudden-drop"), "A2")
        self.assertIsNone(E.detector_label("revert-attribution-collapsed"))
        # 偵測器代碼帶數字，不是 reason_code；凍結列的 reason 才是標準 reason_code。
        self.assertFalse(E.is_reason_code("a1-blast-radius"))
        self.assertTrue(E.is_reason_code("revert-attribution-collapsed"))
        self.assertTrue(E.is_reason_code("nonce-reissue"))

    def test_object_shapes(self):
        blast = E.reason_instance("a1-blast-radius")
        self.assertEqual(len(blast.items[2].items), 3)
        self.assertIs(blast.items[2].items[0], V.NULL)
        churn = E.reason_instance("a1-group-churn", "places", ("gb", None))
        self.assertIs(churn.items[2].items[2], V.NULL)
        self.assertIsInstance(churn.items[2].items[1], V.List)
        anchor = E.reason_instance("a10-trust-anchor", target="trust/anchor.vtx")
        self.assertEqual(anchor.items[2].items[2].text, "trust/anchor.vtx")
        with self.assertRaises(E.E8Error):
            E.reason_instance("a1-blast-radius", "places")
        with self.assertRaises(E.E8Error):
            E.reason_instance("a9-canary", "places", target="c1")
        with self.assertRaises(E.E8Error):
            E.reason_instance("a10-trust-anchor", target="trust/other")
        with self.assertRaises(E.E8Error):
            E.reason_instance("nonce-reissue", None, [], None)
        with self.assertRaises(E.E8Error):
            E.reason_instance("a1-blast-radius", version=2)
        self.assertEqual(E.parse_reason_instance(blast), blast)

    def test_metric_sides(self):
        self.assertEqual(len(E.bound_key(None, "export_bytes")), 32)
        with self.assertRaises(E.E8Error):
            E.bound_key(None, "inserted")
        with self.assertRaises(E.E8Error):
            E.bound_key(("places", ()), "loss_weight")
        with self.assertRaises(E.E8Error):
            E.bound_key(None, "deleted")

    def test_own_session_header(self):
        impacts = [(("_sessions", ()), "inserted", 1), (None, "loss_weight", 4)]
        left = E.without_own_session_header(impacts)
        self.assertEqual(left, [(None, "loss_weight", 4)])
        impacts[0] = (("_sessions", ()), "inserted", 2)
        left = E.without_own_session_header(impacts)
        self.assertEqual(left[0], (("_sessions", ()), "inserted", 1))
        with self.assertRaises(E.E8Error):
            E.without_own_session_header([(None, "loss_weight", 1)])


class TestConfirmation(unittest.TestCase):
    def setUp(self):
        self.digest = E.change_digest("work", [])
        self.report = E.report_hash(E.report_body_bytes(minimal_report()))
        self.blast = E.reason_instance("a1-blast-radius")
        self.blast_key = E.reason_key(self.blast)
        self.loss = E.bound_key(None, "loss_weight")

    def decide(self, **kw):
        body = kw.pop(
            "body",
            E.confirm_body_map(None, [(self.loss, 5)], "low", [self.blast_key], self.report),
        )
        effective = kw.pop("effective", None)
        triggered = kw.pop("triggered", None)
        kw.pop("report_hash_bytes", None)
        proposer_actor = kw.pop("proposer_actor", None)
        proposer_key = kw.pop("proposer_key", None)
        if proposer_actor is not None and "header_actors" not in kw:
            kw["header_actors"] = (proposer_actor,)
        if proposer_key is not None and "header_keys" not in kw:
            kw["header_keys"] = (proposer_key,)
        if triggered is None:
            triggered = [(self.blast, effective or "low")]
        else:
            folded = []
            for item in triggered:
                if (
                    isinstance(item, tuple)
                    and len(item) == 2
                    and isinstance(item[1], str)
                ):
                    folded.append(item)
                else:
                    folded.append((item, effective or "low"))
            triggered = folded
        if effective is not None and "event_severity" not in kw:
            kw["event_severity"] = effective
        base = dict(
            subject=self.digest,
            expected_subject=self.digest,
            triggered=triggered,
            impacts=[(None, "loss_weight", 5)],
            signer_role="owner",
            verdict="allow",
        )
        base.update(kw)
        return E.confirmation_decision(body, **base)

    def test_ok_and_extra_ack(self):
        other = E.reason_key(E.reason_instance("a7-trust-loss"))
        body = E.confirm_body_map(None, [(self.loss, 5)], "low", [other, self.blast_key], self.report)
        decision = self.decide(body=body)
        self.assertEqual(decision, E.Decision(True, "ok"))

    def test_adoption_subject_is_not_the_digest(self):
        adopt = H(0x77)
        decision = self.decide(subject=adopt, expected_subject=adopt)
        self.assertTrue(decision.counts)

    def test_gaps(self):
        self.assertEqual(self.decide(expected_subject=H(0x99)).status, "confirm-subject")
        self.assertTrue(self.decide(report_hash_bytes=H(0x98)).counts)
        missed = self.decide(triggered=[self.blast, E.reason_instance("a7-trust-loss")])
        self.assertEqual(missed.status, "confirm-reasons")
        high = self.decide(effective="high")
        self.assertEqual(high.status, "confirm-severity")
        over = self.decide(impacts=[(None, "loss_weight", 6)])
        self.assertEqual(over.status, "confirm-bounds")
        missing = self.decide(impacts=[(None, "export_bytes", 1)])
        self.assertEqual(missing.status, "confirm-bounds")
        zero = self.decide(impacts=[(None, "export_bytes", 0)])
        self.assertTrue(zero.counts)
        rejected = E.reason_instance("store-frozen")
        body = E.confirm_body_map(None, [(self.loss, 0)], "low", [E.reason_key(rejected)], self.report)
        decision = self.decide(triggered=[(rejected, "reject")], body=body, impacts=[], verdict="reject")
        self.assertEqual(decision.status, "confirm-unconfirmable")

    def test_expiry_role_and_self(self):
        body = E.confirm_body_map(50, [(self.loss, 5)], "low", [self.blast_key], self.report)
        self.assertTrue(self.decide(body=body, t_ms=49).counts)
        self.assertEqual(self.decide(body=body, t_ms=50).status, "confirmation-expired")
        self.assertEqual(self.decide(signer_role="maintainer", effective="low").status, "ok")
        high_body = E.confirm_body_map(None, [(self.loss, 5)], "high", [self.blast_key], self.report)
        self.assertEqual(self.decide(body=high_body, effective="high", signer_role="maintainer").status, "confirm-role")
        self.assertTrue(self.decide(body=high_body, effective="high", signer_role="owner").counts)
        self.assertEqual(
            self.decide(signer_actor="owner", proposer_actor="owner").status,
            "confirm-self",
        )
        self.assertEqual(
            self.decide(signer_actor="second", header_actors=("nominal", "second")).status,
            "confirm-self",
        )
        self.assertEqual(
            self.decide(signer_key=H(1), proposer_key=H(1)).status,
            "confirm-self",
        )
        self.assertEqual(self.decide(signer_is_new_key=True).status, "confirm-new-key")

    def test_critical_quorum(self):
        body = E.confirm_body_map(None, [], "critical", [], self.report)
        owner = self.decide(body=body, effective="critical", impacts=[], triggered=[], signer_role="owner", signer_key=H(1))
        maint = self.decide(body=body, effective="critical", impacts=[], triggered=[], signer_role="maintainer", signer_key=H(2))
        self.assertTrue(owner.counts and owner.needs_pair)
        self.assertTrue(maint.counts and maint.needs_pair)
        subject = self.digest
        body_ce = V.ce_encode(body)
        other = body_ce + b"\x00"
        self.assertTrue(E.quorum_ok("none", []))
        self.assertFalse(E.quorum_ok("critical", [("owner", H(1), subject, body_ce)]))
        self.assertTrue(E.quorum_ok("critical", [
            ("owner", H(1), subject, body_ce),
            ("maintainer", H(2), subject, body_ce),
        ]))
        self.assertFalse(E.quorum_ok("critical", [
            ("owner", H(1), subject, body_ce),
            ("maintainer", H(1), subject, body_ce),
        ]))
        self.assertFalse(E.quorum_ok("critical", [
            ("owner", H(1), subject, body_ce),
            ("maintainer", H(2), subject, other),
        ]))
        self.assertTrue(E.quorum_ok("low", [("maintainer", H(2), subject, body_ce)]))
        self.assertFalse(E.quorum_ok("critical", [("maintainer", H(2), subject, body_ce)]))
        self.assertTrue(E.quorum_ok(
            "critical",
            [("maintainer", H(2), subject, body_ce)],
            anchor_owner_half=True,
        ))

    def test_automation_window(self):
        event = 1_000_000
        limit = event + E.THIRTY_DAYS_MS
        ok_body = E.confirm_body_map(limit, [(self.loss, 5)], "low", [self.blast_key], self.report)
        decision = self.decide(body=ok_body, signer_role="automation", t_ms=event, event_ms=event)
        self.assertTrue(decision.counts)
        far = E.confirm_body_map(limit + 1, [(self.loss, 5)], "low", [self.blast_key], self.report)
        self.assertEqual(
            self.decide(body=far, signer_role="automation", t_ms=event, event_ms=event).status,
            "confirm-automation-window",
        )
        self.assertEqual(
            self.decide(signer_role="automation", t_ms=event, event_ms=event).status,
            "confirm-automation-window",
        )
        self.assertEqual(
            self.decide(body=ok_body, signer_role="automation", t_ms=limit, event_ms=event).status,
            "confirmation-expired",
        )
        high = E.confirm_body_map(limit, [], "high", [], self.report)
        self.assertEqual(
            self.decide(body=high, signer_role="automation", effective="high", impacts=[], triggered=[], t_ms=event, event_ms=event).status,
            "confirm-role",
        )
        critical = E.confirm_body_map(None, [(self.loss, 5)], "critical", [self.blast_key], self.report)
        self.assertEqual(
            self.decide(body=critical, signer_role="maintainer", effective="high").status,
            "confirm-role",
        )
        expires = event + E.HOUR_MS
        soon = E.confirm_body_map(expires, [(self.loss, 5)], "low", [self.blast_key], self.report)
        self.assertEqual(
            self.decide(body=soon, t_ms=event, ci=True).status,
            "confirmation-expiring",
        )
        self.assertTrue(self.decide(body=soon, t_ms=event, ci=False).counts)
        self.assertTrue(self.decide(body=soon, t_ms=event - 1, ci=True).counts)

    def test_ci_hour_at_i64_max_is_limit(self):
        # 一小時加上去超出 i64 是 Limit，不飽和（同 Rust confirm_failures）。
        top = E.confirm_body_map(V.I64_MAX, [(self.loss, 5)], "low", [self.blast_key], self.report)
        fit = V.I64_MAX - E.HOUR_MS
        self.assertEqual(self.decide(body=top, t_ms=fit, ci=True).status, "confirmation-expiring")
        for t_ms in (fit + 1, V.I64_MAX):
            with self.assertRaises(E.E8Error) as ctx:
                self.decide(body=top, t_ms=t_ms, ci=True)
            self.assertEqual(ctx.exception.kind, "Limit")
        self.assertTrue(self.decide(body=top, t_ms=fit + 1, ci=False).counts)

    def test_shape_and_limits(self):
        wrong = V.Map(
            [
                ("max_severity", V.Str("low")),
                ("impact_bounds_seen", V.List([])),
                ("reasons_acked", V.List([])),
                ("report_hash_seen", V.Bytes(self.report)),
            ]
        )
        self.assertEqual(self.decide(body=wrong, triggered=[], impacts=[]).status, "confirm-shape")
        extra = E.confirm_body_map(None, [], "low", [], self.report)
        entries = list(extra.entries) + [("proposal", V.Str("x"))]
        self.assertIsNone(E.read_confirm_body(V.Map(entries)))
        pairs = []
        acked = []
        for index in range(129):
            pairs.append(V.Bytes(index.to_bytes(32, "big")))
            pairs.append(V.Int(0))
        too_many = V.Map(
            [
                ("impact_bounds_seen", V.List(pairs)),
                ("max_severity", V.Str("low")),
                ("reasons_acked", V.List([])),
                ("report_hash_seen", V.Bytes(self.report)),
            ]
        )
        self.assertIsNone(E.read_confirm_body(too_many))
        with self.assertRaises(E.E8Error) as ctx:
            E.confirm_body_map(None, [(index.to_bytes(32, "big"), 0) for index in range(129)], "low", [], self.report)
        self.assertEqual(ctx.exception.kind, "Limit")
        # 項數上限先於 4 KiB 判，截成 128 對會改成 confirm body 的 Limit。
        self.assertIn("impact_bounds_seen", str(ctx.exception))
        for index in range(257):
            acked.append(V.Bytes((index + 1).to_bytes(32, "big")))
        too_acked = V.Map(
            [
                ("impact_bounds_seen", V.List([])),
                ("max_severity", V.Str("low")),
                ("reasons_acked", V.List(acked)),
                ("report_hash_seen", V.Bytes(self.report)),
            ]
        )
        self.assertIsNone(E.read_confirm_body(too_acked))
        with self.assertRaises(E.E8Error) as ctx:
            E.confirm_body_map(None, [], "low", [((index + 1).to_bytes(32, "big")) for index in range(257)], self.report)
        self.assertEqual(ctx.exception.kind, "Limit")
        self.assertIn("reasons_acked", str(ctx.exception))
        unsorted = V.Map(
            [
                ("impact_bounds_seen", V.List([V.Bytes(H(2)), V.Int(0), V.Bytes(H(1)), V.Int(0)])),
                ("max_severity", V.Str("low")),
                ("reasons_acked", V.List([])),
                ("report_hash_seen", V.Bytes(self.report)),
            ]
        )
        self.assertIsNone(E.read_confirm_body(unsorted))
        odd = V.Map(
            [
                ("impact_bounds_seen", V.List([V.Bytes(H(1))])),
                ("max_severity", V.Str("low")),
                ("reasons_acked", V.List([])),
                ("report_hash_seen", V.Bytes(self.report)),
            ]
        )
        self.assertIsNone(E.read_confirm_body(odd))

    def test_header_not_counted_in_bounds(self):
        inserted = E.bound_key(("_sessions", ()), "inserted")
        impacts = [(("_sessions", ()), "inserted", 1)]
        body = E.confirm_body_map(None, [], "low", [self.blast_key], self.report)
        bare = self.decide(body=body, impacts=impacts)
        self.assertEqual(bare.gaps, ("bounds",))
        dropped = self.decide(body=body, impacts=impacts, own_session=("_sessions", ()))
        self.assertTrue(dropped.counts)
        body_one = E.confirm_body_map(None, [(inserted, 1)], "low", [self.blast_key], self.report)
        still = self.decide(body=body_one, impacts=[(("_sessions", ()), "inserted", 2)], own_session=("_sessions", ()))
        self.assertTrue(still.counts)


class TestA1(unittest.TestCase):
    def test_fifths_thresholds(self):
        self.assertEqual(E.a1_severity(2000), "none")
        self.assertEqual(E.a1_severity(2001), "low")
        self.assertEqual(E.a1_severity(10000), "low")
        self.assertEqual(E.a1_severity(10001), "high")
        self.assertEqual(E.a1_severity(20000), "high")
        self.assertEqual(E.a1_severity(20001), "reject")
        self.assertEqual(E.a1_primary_signer(10000, False, 50), "maintainer-or-owner")
        self.assertEqual(E.a1_primary_signer(10000, True, 50), "owner")
        self.assertEqual(E.a1_primary_signer(10000, False, 51), "owner")
        self.assertEqual(E.a1_primary_signer(10001, False, 0), "owner")
        self.assertFalse(E.a1_needs_second_maintainer(20000))
        self.assertTrue(E.a1_needs_second_maintainer(20001))


class TestFreeze(unittest.TestCase):
    def test_row_shape_and_ids(self):
        self.assertFalse(E.guard_row_id_ok("nope"))
        self.assertTrue(E.guard_row_id_ok("freeze"))
        self.assertTrue(E.guard_row_id_ok("inv-rule"))
        self.assertFalse(E.guard_row_id_ok("inv-"))
        with self.assertRaises(E.E8Error):
            E.freeze_row(False, 0)
        quiet = E.parse_freeze_row(E.freeze_row(False, 1))
        self.assertEqual(quiet, E.FreezeRow(False, 1, None, None))
        frozen = E.parse_freeze_row(E.freeze_row(True, 7, "ops-halt", SIG))
        self.assertEqual(frozen.epoch, 7)
        self.assertEqual(frozen.sig, SIG)
        self.assertEqual(E.absent_freeze().epoch, 0)
        message = E.freeze_signing_message("ops-halt", 7)
        self.assertTrue(message.startswith(E.DOM_FREEZE_SIG))
        with self.assertRaises(E.E8Error):
            E.freeze_signing_message("Ops halt", 7)

    def test_sig_shape_is_e4(self):
        rsa_key = E.RSA_KEY_PREFIX + bytes([0x80]) + bytes(510) + bytes([0x01])
        self.assertEqual(len(rsa_key), 535)
        E.freeze_row(True, 1, "ops-halt", (rsa_key, bytes(512)))
        bad = (
            (H(0x51)[:31], SIG[1]),
            (H(0x51), SIG[1][:63]),
            (H(0x51), bytes(512)),
            (rsa_key, SIG[1]),
            (E.RSA_KEY_PREFIX + bytes([0x80]) + bytes(510) + bytes([0x02]), bytes(512)),
            (E.RSA_KEY_PREFIX + bytes(511) + bytes([0x01]), bytes(512)),
            (b"\x01" + rsa_key[1:], bytes(512)),
        )
        for sig in bad:
            with self.assertRaises(E.E8Error):
                E.freeze_row(True, 1, "ops-halt", sig)
            raw = V.Map(
                [
                    ("frozen", V.Bool(True)),
                    ("freeze_epoch", V.Int(1)),
                    ("reason", V.Str("ops-halt")),
                    ("sig", V.Map([("key", V.Bytes(sig[0])), ("sig", V.Bytes(sig[1]))])),
                ]
            )
            with self.assertRaises(E.E8Error):
                E.parse_freeze_row(raw)
            self.assertEqual(E.classify_direct_edit(None, raw, True), "control-row-invalid")

    def test_transitions(self):
        kind, encoded = E.apply_freeze(None, "ops-halt", 0, SIG, True, "owner")
        self.assertEqual(kind, "write")
        self.assertEqual(E.classify_direct_edit(None, encoded, True), "no-reason")
        self.assertEqual(E.classify_direct_edit(None, encoded, False), "guard-freeze-direct")
        again = E.apply_freeze(E.parse_freeze_row(encoded), "other-reason", 0, SIG, True, "automation")
        self.assertEqual(again[0], "unchanged")
        # 同世代重送也先驗簽章再驗角色，兩者都過才回原列。
        frozen = E.parse_freeze_row(encoded)
        self.assertEqual(E.apply_freeze(frozen, "ops-halt", 0, SIG, False, "automation"), ("reject", "bad-signature"))
        self.assertEqual(E.apply_freeze(frozen, "ops-halt", 0, SIG, False, "release"), ("reject", "bad-signature"))
        self.assertEqual(E.apply_freeze(frozen, "ops-halt", 0, SIG, True, "release"), ("reject", "role"))
        self.assertEqual(E.apply_freeze(None, "ops-halt", 0, SIG, False, None), ("reject", "bad-signature"))
        # 原因不是原因代碼、世代為負、簽章形狀不對：本機輸入錯（Invalid），不是 guard-freeze-direct。
        for args in (("BAD!", 0, SIG), ("ops-halt", -1, SIG), ("ops-halt", 0, (H(0x51)[:31], SIG[1]))):
            with self.assertRaises(E.E8Error) as ctx:
                E.apply_freeze(None, args[0], args[1], args[2], True, "owner")
            self.assertEqual(ctx.exception.kind, "Invalid")
        kind, lifted = E.apply_unfreeze(E.parse_freeze_row(encoded), "owner")
        self.assertEqual(kind, "write")
        self.assertEqual(E.classify_direct_edit(E.parse_freeze_row(encoded), lifted, False), "a10-unfreeze")
        self.assertEqual(E.apply_unfreeze(E.parse_freeze_row(encoded), "automation")[0], "reject")
        self.assertEqual(E.apply_freeze(None, "ops-halt", 0, SIG, True, "release"), ("reject", "role"))
        self.assertEqual(E.apply_freeze(None, "ops-halt", 3, SIG, True, "owner"), ("reject", "epoch-mismatch"))
        top = E.freeze_row(True, V.I64_MAX, "ops-halt", SIG)
        with self.assertRaises(E.E8Error) as ctx:
            E.apply_unfreeze(E.parse_freeze_row(top), "maintainer")
        self.assertEqual(ctx.exception.kind, "Limit")
        shrunk = E.freeze_row(True, 0, "ops-halt", SIG)
        # 世代從 7 改回 0：變小。
        later = E.freeze_row(True, 7, "ops-halt", SIG)
        self.assertEqual(E.classify_direct_edit(E.parse_freeze_row(later), shrunk, True), "guard-freeze-direct")
        self.assertEqual(E.classify_direct_edit(None, V.Map([]), True), "control-row-invalid")
        self.assertEqual(E.classify_direct_edit(V.Str("nope"), encoded, True), "control-row-invalid")


class TestN47(unittest.TestCase):
    def test_instance_key_and_record_len(self):
        key = "5c0b16d47bda68cf2a1620b1bd9f8dc4208571201c0fe3cacd4c260a73164527"
        self.assertEqual(E.inv_instance_key(["t", "r1"]).hex(), key)
        self.assertEqual(E.violation_key(["t", "r1"]), key)
        self.assertEqual(E.record_len("t", "r1", [("a", "x")]), 29)
        self.assertEqual(E.record_len("t", "r1", [("a", "x" * 125)]), 153)
        self.assertEqual(E.record_len("t", "r1", [("a", "x" * 126)]), 155)
        self.assertEqual(E.record_len("t", "r1", [("a", "x" * 1048576)]), 1048608)
        self.assertEqual(E.budget_bytes([
            ("t", "r1", [("a", "x")]),
            ("t", "r2", [("a", "y" * 126)]),
            ("t", "r3", None),
        ]), 184)

    def test_unique_groups_and_revoke(self):
        same = {"region": "east", "text": "v"}
        groups = E.unique_conflict_groups(
            [("r1", same), ("r2", dict(same)), ("r3", dict(same))],
            ["region"],
            "text",
        )
        self.assertEqual(groups, [("r1", ["r1", "r2", "r3"], 2)])
        dropped = E.unique_conflict_groups(
            [("r1", None), ("r2", dict(same)), ("r3", dict(same))],
            ["region"],
            "text",
        )
        self.assertEqual(dropped[0][0], "r2")
        self.assertEqual(dropped[0][2], 1)
        split = E.unique_conflict_groups(
            [("r1", {"region": "a", "text": "v"}), ("r2", {"region": "b", "text": "v"})],
            ["region"],
            "text",
        )
        self.assertEqual(split, [])
        missing = E.unique_conflict_groups(
            [("r1", {"text": "v"}), ("r2", {"text": "v"})],
            ["region"],
            "text",
        )
        self.assertEqual(missing, [("r1", ["r1", "r2"], 1)])
        nulls = E.unique_conflict_groups(
            [("r1", {"text": None}), ("r2", {"text": None})],
            ["region"],
            "text",
        )
        self.assertEqual(nulls, [])
        order = E.unique_conflict_groups(
            [("r9", {"text": "v"}), ("r10", {"text": "v"})],
            [],
            "text",
        )
        self.assertEqual(order[0][0], "r10")
        self.assertTrue(E.unique_revoke_not_worse([["r2", "r3"]], [["r1", "r2", "r3"]], []))
        self.assertFalse(E.unique_revoke_not_worse([["a", "d"]], [["a", "b", "c"]], [["a"]]))

    def test_unique_groups_nested_field(self):
        # `body.text` reads the nested map entry when there is no
        # top-level field of that name; a top-level `body.text` wins. Same
        # cases as `unique_reads_a_nested_map_entry` (tests/e8_t4_invariant.rs).
        body = lambda t: V.Map([("text", V.Str(t))])
        nested = E.unique_conflict_groups(
            [
                ("r1", {"region": "gb", "body": body("same")}),
                ("r2", {"region": "gb", "body": body("same")}),
                ("r3", {"region": "ie", "body": body("same")}),
                ("r4", {"region": "gb", "body": body("other")}),
                ("f1", {"region": "gb", "body": "same"}),
                ("f2", {"region": "gb", "body": "same"}),
                ("f3", {"region": "gb", "body": V.Map([])}),
                ("f4", {"region": "gb", "body": V.Map([])}),
            ],
            ["region"],
            "body.text",
        )
        self.assertEqual(nested, [("r1", ["r1", "r2"], 1)])
        top = E.unique_conflict_groups(
            [
                ("g1", {"region": "gb", "body": body("same"), "body.text": "a"}),
                ("g2", {"region": "gb", "body": body("same"), "body.text": "b"}),
            ],
            ["region"],
            "body.text",
        )
        self.assertEqual(top, [])

    def test_samples_aggregate_and_session(self):
        rows = E._sample_rows([("z", "m", "name"), ("aa", "m", None), ("aa", "m", "name")])
        self.assertEqual(rows[0].items[0].text, "aa")
        self.assertIs(rows[0].items[2], V.NULL)
        self.assertEqual(rows[2].items[0].text, "z")
        inst = E.reason_instance("a1-blast-radius")
        hits = [
            (inst, "low", "u1", ("z", "m", None)),
            (inst, "high", "u1", ("aa", "m", "name")),
            (inst, "low", "u2", ("aa", "m", "name")),
        ]
        again = list(reversed(hits))
        one = E.aggregate_reason_hits(hits)
        two = E.aggregate_reason_hits(again)
        self.assertEqual(one, two)
        self.assertEqual(one[0][1], "high")
        self.assertEqual(one[0][2], 2)
        self.assertEqual(one[0][3][0][0], "aa")
        built = []
        for grouped in (one, two):
            _instance, raw, count, samples = grouped[0]
            built.append(E.report_body_bytes(E.build_report(
                E.build_op("work", None, "commit"),
                SESS,
                "owner",
                "",
                E.build_policy(None, None, None),
                VIEW,
                E.change_digest("work", []),
                DB,
                reasons=[(inst, raw, "none", "high", count, samples)],
            )))
        self.assertEqual(built[0], built[1])
        self.assertEqual(
            E.nominal_session_id([("s2", "owner"), ("s1", "maintainer"), ("zz", "unattributed")]),
            "s1",
        )
        impacts = [(("_sessions", ()), "inserted", 3)]
        self.assertEqual(E.without_own_session_header(impacts), [(("_sessions", ()), "inserted", 2)])

    def test_dim_and_closed_rejects(self):
        self.assertIs(E.dim_project(None), V.NULL)
        self.assertIs(E.dim_project(V.NULL), V.NULL)
        self.assertEqual(E.dim_project("gb").text, "gb")
        self.assertIs(E.dim_project("A"), V.NULL)
        self.assertIs(E.dim_project(["gb"]), V.NULL)
        self.assertEqual(E.dim_project(9999).value, 9999)
        self.assertIs(E.dim_project(10000), V.NULL)
        field = E.reason_instance("dimension-value", "places", target="name")
        self.assertEqual(field.items[2].items[2].text, "name")
        with self.assertRaises(E.E8Error):
            E.reason_instance("dimension-value", "places")
        with self.assertRaises(E.E8Error):
            E.reason_instance("a10-trust-anchor", "places", target="trust/anchor.vtx")
        with self.assertRaises(E.E8Error):
            E.reason_instance("a10-trust-anchor")
        with self.assertRaises(E.E8Error):
            E.reason_instance("a2-unverified", "places", ("gb",))
        with self.assertRaises(E.E8Error):
            E.reason_instance("grant-missing", "_grants", target="name")
        grant = E.reason_instance("grant-missing", "_grants", target="ab" * 32)
        self.assertEqual(grant.items[2].items[0].text, "_grants")
        self.assertEqual(E.dim_project("a-b").text, "a-b")

    def test_grant_decision(self):
        owner = (H(1), "owner", True)
        maint = (H(2), "maintainer", True)
        limits = {"insert": 10000, "modify": 0, "delete": 0}
        usage = {"insert": 10000, "modify": 0, "delete": 0}

        def ins(n):
            return {"insert": n, "modify": 0, "delete": 0}

        none = ins(0)
        self.assertEqual(E.grant_w(0, 0, 10000, 0), 10000)
        self.assertEqual(E.grant_w(0, 0, 10001, 0), 10001)
        self.assertEqual(E.grant_w(0, 0, 20000, 0), 20000)
        self.assertEqual(E.grant_w(0, 0, 20001, 0), 20001)
        ok = E.grant_decision("owner", [owner], limits, usage, 0, 50)
        self.assertEqual(ok, ())
        self.assertEqual(E.grant_decision("maintainer", [maint], limits, none, 0, 50), ())
        role = E.grant_decision("maintainer", [maint], ins(10001), none, 0, 0)
        self.assertEqual(role, ("grant-role",))
        self.assertEqual(E.grant_decision("owner", [owner], ins(10001), none, 0, 0), ())
        self.assertEqual(E.grant_decision("owner", [owner], ins(20000), none, 0, 0), ())
        self.assertEqual(E.grant_decision("owner", [owner], ins(20001), none, 0, 0), ("grant-role",))
        same = E.grant_decision(
            "owner",
            [(H(1), "owner", True), (H(1), "owner", True)],
            ins(20001),
            none,
            0,
            0,
        )
        self.assertEqual(same, ("grant-role",))
        paired = E.grant_decision(
            "owner",
            [owner, maint],
            ins(20001),
            none,
            0,
            0,
        )
        self.assertEqual(paired, ())
        two_maint = E.grant_decision("maintainer", [maint, (H(3), "maintainer", True)], ins(20001), none, 0, 0)
        self.assertEqual(two_maint, ("grant-role",))
        # W 用簽署的 limits，不用 usage：簽了 2,000 筆刪除、只用 1 筆，W = 30,000。
        signed_delete = {"insert": 0, "modify": 0, "delete": 2000}
        used_one = {"insert": 0, "modify": 0, "delete": 1}
        self.assertEqual(E.grant_decision("maintainer", [maint], signed_delete, used_one, 0, 0), ("grant-role",))
        self.assertEqual(E.grant_decision("owner", [owner], signed_delete, used_one, 0, 0), ("grant-role",))
        self.assertEqual(E.grant_decision("owner", [owner, maint], signed_delete, used_one, 0, 0), ())
        # 用量大、簽署額度小：角色照小額判，逾額另列。
        self.assertEqual(
            E.grant_decision("maintainer", [maint], ins(10), ins(50000), 0, 0),
            ("grant-exceeded-insert",),
        )
        # 級別 4 以上的權重都是 16。
        self.assertEqual(E.grant_decision("maintainer", [maint], ins(1), none, 5, 0), ())
        self.assertEqual(
            E.grant_decision("maintainer", [maint], {"insert": 0, "modify": 0, "delete": 1}, none, 255, 0),
            ("grant-role",),
        )
        bad = E.grant_decision("owner", [(H(1), "owner", False), owner], limits, usage, 0, 0)
        self.assertEqual(bad, ("grant-bad-signature",))
        d4 = {"insert": 0, "modify": 0, "delete": 1}
        self.assertEqual(
            E.grant_decision("maintainer", [maint], d4, {"insert": 1, "modify": 0, "delete": 0}, 4, 0),
            ("grant-role",),
        )
        self.assertEqual(
            E.grant_decision("maintainer", [maint], limits, usage, 0, 51),
            ("grant-role",),
        )
        expired = E.grant_decision(
            "owner",
            [owner],
            {"insert": 0, "modify": 0, "delete": 0},
            {"insert": 1, "modify": 0, "delete": 0},
            0,
            0,
            expired=True,
        )
        self.assertEqual(expired, ("grant-expired",))
        self.assertEqual(E.grant_decision("owner", [], limits, usage, 0, 0), ("grant-unsigned",))
        self.assertEqual(
            E.grant_decision("owner", [owner], limits, usage, 0, 0, present=False, expired=True),
            ("grant-missing",),
        )
        over = E.grant_decision(
            "owner",
            [owner],
            {"insert": 1, "modify": 1, "delete": 1},
            {"insert": 2, "modify": 1, "delete": 2},
            1,
            10,
            op_level=2,
            op_loss=11,
        )
        self.assertEqual(over, (
            "grant-exceeded-insert",
            "grant-exceeded-delete",
            "grant-exceeded-level",
            "grant-exceeded-loss",
        ))

    def test_confirm_body_4kib(self):
        blob = H(1)
        reasons = [index.to_bytes(32, "big") for index in range(1, 6)]

        def bounds(extra):
            rows = []
            for index in range(106):
                limit = 64 if index < extra else 0
                rows.append(((index + 1).to_bytes(32, "big"), limit))
            return rows

        under = E.confirm_body_map(None, bounds(0), "low", reasons, blob)
        exact = E.confirm_body_map(None, bounds(1), "low", reasons, blob)
        self.assertEqual(len(V.ce_encode(under)), 4095)
        self.assertEqual(len(V.ce_encode(exact)), 4096)
        self.assertIsNotNone(E.read_confirm_body(under))
        self.assertIsNotNone(E.read_confirm_body(exact))
        with self.assertRaises(E.E8Error) as ctx:
            E.confirm_body_map(None, bounds(2), "low", reasons, blob)
        self.assertEqual(ctx.exception.kind, "Limit")
        over = V.Map(
            [
                ("impact_bounds_seen", E._bounds_list(bounds(2))),
                ("max_severity", V.Str("low")),
                ("reasons_acked", E._acked_list(reasons)),
                ("report_hash_seen", V.Bytes(blob)),
            ]
        )
        self.assertEqual(len(V.ce_encode(over)), 4097)
        self.assertIsNone(E.read_confirm_body(over))

    def test_grant_frames(self):
        import systables_ref as S

        if not hasattr(S, "frame_sshsig"):
            # 外框格式尚未同步時略過外框比對。
            self.skipTest("systables_ref.py 尚未同步新的 grant 外框")

        def ssh(data):
            return len(data).to_bytes(4, "big") + data

        pub = ssh(b"ssh-ed25519") + ssh(bytes([3]) * 32)
        sig_a = ssh(b"ssh-ed25519") + ssh(bytes([4]) * 64)
        sig_b = ssh(b"ssh-ed25519") + ssh(bytes([5]) * 64)
        frame_a = S.frame_sshsig(pub, sig_a)
        frame_b = S.frame_sshsig(pub, sig_b)
        self.assertEqual(S.parse_sshsig(frame_a), frame_a)
        self.assertNotEqual(frame_a, frame_b)
        modulus = bytes([0x80]) + bytes(510) + bytes([0x01])
        rsa_key = S.RSA_PREFIX + modulus
        self.assertEqual(len(rsa_key), 535)
        rsa_sig = ssh(b"rsa-sha2-512") + ssh(bytes([9]) * 512)
        rsa_frame = S.frame_sshsig(rsa_key, rsa_sig)
        self.assertEqual(S.parse_sshsig(rsa_frame), rsa_frame)
        even = S.RSA_PREFIX + bytes([0x80]) + bytes(510) + bytes([0x02])
        with self.assertRaises(S.SystableError):
            S.parse_sshsig(S.frame_sshsig(even, rsa_sig))
        foreign = (
            S.SSHSIG_MAGIC
            + (1).to_bytes(4, "big")
            + ssh(pub)
            + ssh(b"cretula")
            + ssh(b"")
            + ssh(b"sha512")
            + ssh(sig_a)
        )
        self.assertEqual(S.parse_sshsig(foreign), foreign)
        sha = (
            S.SSHSIG_MAGIC
            + (1).to_bytes(4, "big")
            + ssh(pub)
            + ssh(b"cretula")
            + ssh(b"")
            + ssh(b"sha256")
            + ssh(sig_a)
        )
        with self.assertRaises(S.SystableError):
            S.parse_sshsig(sha)
        base = dict(
            actor="owner",
            scope="",
            tables=[],
            limits={"insert": 0, "modify": 0, "delete": 0},
            max_level_touched=0,
            max_loss_weight=0,
            expires_ms=1,
            instruction_ref="",
            instruction_hash=H(1),
            issued_by="owner",
        )
        ordered = [frame_a, frame_b] if frame_a < frame_b else [frame_b, frame_a]
        S.Grant(sigs=ordered, **base).validate()
        with self.assertRaises(S.SystableError):
            S.Grant(sigs=list(reversed(ordered)), **base).validate()
        with self.assertRaises(S.SystableError):
            S.Grant(sigs=[ordered[0]] * 2, **base).validate()
        with self.assertRaises(S.SystableError):
            S.Grant(sigs=ordered * 5, **base).validate()


def _swap_report_key(body, key, value):
    parsed = E.parse_report(body)
    return V.ce_encode(V.Map([(k, value if k == key else v) for k, v in parsed.entries]))


class TestT1a(unittest.TestCase):
    def test_full_report_and_shuffled_inputs(self):
        body = E.report_body_bytes(full_report())
        self.assertEqual(E.report_body_bytes(full_report(shuffle=True)), body)
        self.assertEqual(V.ce_encode(E.parse_report(body)), body)
        fields = dict(E.parse_report(body).entries)
        self.assertEqual([item.text for item in fields["disabled"].items], ["a10", "a2"])
        self.assertEqual(len(fields["unverified"].items), 2)
        drops = [[item.value for item in row.items] for row in fields["trust"].entries[1][1].items]
        self.assertEqual(drops, [[2, 0, 1], [3, 1, 3]])
        restore = fields["op"].entries[3][1].items[1]
        self.assertEqual([row.items[0].text for row in restore.items], ["A", "b"])
        second = [V.ce_encode(row.items[1]) for row in fields["groups"].items if row.items[0].text == "places"]
        self.assertEqual(second[:3], [b"\x00", b"\x07\x00", b"\x07\x01\x00"])

    def test_shuffled_encoded_lists_rejected(self):
        body = E.report_body_bytes(full_report())
        fields = dict(E.parse_report(body).entries)
        for key in ("groups", "fields", "export", "invariants", "reasons", "unverified", "disabled"):
            items = list(fields[key].items)
            bad = _swap_report_key(body, key, V.List(list(reversed(items))))
            with self.assertRaises(E.E8Error, msg=key) as ctx:
                E.parse_report(bad)
            self.assertEqual(ctx.exception.kind, "Invalid")
        dup = _swap_report_key(body, "disabled", V.List([V.Str("a10"), V.Str("a10")]))
        with self.assertRaises(E.E8Error):
            E.parse_report(dup)

    def test_four_bad_bodies(self):
        good = E.report_body_bytes(report_with_reason())
        fields = dict(E.parse_report(good).entries)
        reason = fields["reasons"].items[0]
        bads = [
            _swap_report_key(good, "roots", V.Map([("db", V.NULL), ("levels", V.NULL)])),
            _swap_report_key(good, "reasons", V.List([V.List(reason.items[:3])])),
            _swap_report_key(
                good,
                "reasons",
                V.List([V.List(reason.items[:7] + [V.List([
                    V.List([V.Str("places"), V.Str("p%02d" % i), V.NULL]) for i in range(21)
                ])])]),
            ),
            _swap_report_key(good, "invariants", V.List([V.List([V.Str("r"), V.Str("ok"), V.Int(0)])])),
        ]
        for bad in bads:
            with self.assertRaises(E.E8Error) as ctx:
                E.parse_report(bad)
            self.assertEqual(ctx.exception.kind, "Invalid")
            with self.assertRaises(E.E8Error) as ctx:
                E.load_report_record(E.report_id(bad), bad)
            self.assertEqual(ctx.exception.kind, "Unparseable")
        self.assertIsNotNone(E.load_report_record(E.report_id(good), good))
        with self.assertRaises(E.E8Error) as ctx:
            E.load_report_record(E.report_id(good)[:-1] + "0", good)
        self.assertEqual(ctx.exception.kind, "Unparseable")

    def test_invariant_keys_and_verdicts(self):
        key = E.violation_key(["t", "r1"])
        for wrong in (key.upper(), key[:-1], key + "0"):
            with self.assertRaises(E.E8Error):
                E.build_invariants([("u", "violated", 1, [(wrong, 1)])])
        with self.assertRaises(E.E8Error):
            E.build_invariants([("u", "violated", 2, [(key, 1), (key, 1)])])
        with self.assertRaises(E.E8Error):
            E.build_invariants([("a12", "ok", 0, [])])
        for kind, severity in (("allow", "low"), ("confirm", None), ("confirm", "none"), ("reject", "high")):
            with self.assertRaises(E.E8Error):
                E.build_verdict(kind, severity)

    def test_projection(self):
        self.assertEqual(E.projected_root(guard_rows_original()), P.table_root([
            (b"freeze", H(0x71)), (b"limits", H(0x73)),
        ]))
        self.assertNotEqual(E.projected_root(guard_leaves_kept()), E.projected_root(guard_rows_original()))
        self.assertIsNone(E.projected_root([]))
        policy = dict(E.parse_report(E.report_body_bytes(projected_report([], [], [], []))).entries)["policy"]
        self.assertEqual([value for _key, value in policy.entries], [V.NULL, V.NULL, V.NULL])
        self.assertEqual(
            E.projected_trust_view(ANCHOR, []),
            E.sha256(names.DOM_TRUST_VIEW + ANCHOR + P.empty_root()),
        )

    def test_dedupe_and_undelete(self):
        swapped = [E.build_op("work", None, "undelete", rows) for rows in (
            [("t", "b", H(1)), ("t", "a", H(2))],
            [("t", "a", H(2)), ("t", "b", H(1))],
        )]
        self.assertEqual(V.ce_encode(swapped[0]), V.ce_encode(swapped[1]))
        for rows in ([("t", "a", H(1)), ("t", "a", H(1))], [("t", "a", H(1)), ("t", "a", H(2))]):
            with self.assertRaises(E.E8Error):
                E.build_op("work", None, "undelete", rows)
        with self.assertRaises(E.E8Error):
            E.build_trust(records_dropped=[(1, 1, 1)])
        self.assertEqual(len(E.build_unverified([("a1", "no-index"), ("a1", "no-index")]).items), 1)

    def test_confirm_claim_limit(self):
        report = E.report_hash(E.report_body_bytes(minimal_report()))
        digest = E.change_digest("work", [])

        def claim(pairs, bumps):
            rows = [((index + 1).to_bytes(32, "big"), 64 if index < bumps else 0) for index in range(pairs)]
            body = E.confirm_body_map(None, rows, "low", [], report)
            return E.confirm_claim_value(digest, "owner", VALID_MS, SESS, body)

        def size(pairs, bumps):
            try:
                return len(V.ce_encode(claim(pairs, bumps)))
            except E.E8Error:
                return 4097

        pairs = 0
        while size(pairs + 1, 0) <= 4096:
            pairs += 1
        bumps = 4096 - size(pairs, 0)
        self.assertEqual(len(V.ce_encode(claim(pairs, bumps))), 4096)
        with self.assertRaises(E.E8Error) as ctx:
            claim(pairs, bumps + 1)
        self.assertEqual(ctx.exception.kind, "Limit")


def _groups_by_key(groups):
    return {(table, dims): tuple(nums) for table, dims, *nums in groups}


EAST = (V.Str("east"),)
WEST = (V.Str("west"),)
NORTH = (V.Str("north"),)


class TestT1b(unittest.TestCase):
    def test_closed_table_rows(self):
        rows = E.closed_table_rows()
        self.assertEqual(len(rows), 89)
        self.assertEqual(rows["grant-role"], "grant|reject|0")
        self.assertEqual(rows["a7-tidy-reviews"], "all-null|low|1")
        self.assertEqual(rows["a1-blast-radius"], "all-null|low,high,reject|1")
        self.assertEqual(rows["a9-unverified"], "canary,table,all-null|low|1")

    def test_group_second_slot_null_is_invalid(self):
        for code in ("a1-group-churn", "a2-sudden-drop", "a2-group-zeroed", "a6-new-combination", "a15-cumulative-drift"):
            with self.assertRaises(E.E8Error, msg=code):
                E.reason_instance(code, "t", None)
            bad = V.List([V.Str(code), V.Int(1), V.List([V.Str("t"), V.NULL, V.NULL])])
            with self.assertRaises(E.E8Error, msg=code):
                E.parse_reason_instance(bad)

    def test_all_zero_rows_are_not_canonical(self):
        with self.assertRaises(E.E8Error):
            E.build_groups([("t", (), 5, 0, 0, 0, 0, 5)])
        with self.assertRaises(E.E8Error):
            E.build_fields([("t", "a", 5, 0, 0, 0)])
        good = E.report_body_bytes(report_with_reason())
        zero_group = V.List([V.List([V.Str("places"), V.List([]), V.Int(1), V.Int(0), V.Int(0), V.Int(0), V.Int(0), V.Int(1)])])
        zero_field = V.List([V.List([V.Str("places"), V.Str("name"), V.Int(3), V.Int(0), V.Int(0), V.Int(0)])])
        for key, value in (("groups", zero_group), ("fields", zero_field)):
            with self.assertRaises(E.E8Error, msg=key) as ctx:
                E.parse_report(_swap_report_key(good, key, value))
            self.assertEqual(ctx.exception.kind, "Invalid")

    def test_export_and_fields_order_across_tables_and_lengths(self):
        report = E.build_report(
            E.build_op("work", None, "commit"),
            SESS,
            "owner",
            "",
            E.build_policy(None, None, None),
            VIEW,
            E.change_digest("work", []),
            DB,
            fields=[("z", "a", 1, 1, 0, 0), ("b", "c", 1, 0, 1, 0), ("aa", "z", 1, 0, 0, 1)],
            export=[("b", 1, 1, "exact", 1), ("aa", 1, 1, "exact", 1)],
        )
        parsed = dict(E.parse_report(E.report_body_bytes(report)).entries)
        self.assertEqual([row.items[0].text for row in parsed["export"].items], ["aa", "b"])
        self.assertEqual(
            [(row.items[0].text, row.items[1].text) for row in parsed["fields"].items],
            [("aa", "z"), ("b", "c"), ("z", "a")],
        )

    def test_own_header_three_cases(self):
        own = ("_sessions", ())
        self.assertEqual(E.without_own_session_header([(own, "inserted", 2)]), [(own, "inserted", 1)])
        self.assertEqual(E.without_own_session_header([(own, "inserted", 1), (None, "loss_weight", 3)]), [(None, "loss_weight", 3)])
        with self.assertRaises(E.E8Error):
            E.without_own_session_header([(own, "removed", 1)])
        with self.assertRaises(E.E8Error):
            E.without_own_session_header([(own, "inserted", 1), (own, "inserted", 1)])

    def test_move_group_counts(self):
        base = t1b_base()
        m = E.materialize(base, [ins(header_a()), move_p1()], ("local", sid(header_a())))
        g = _groups_by_key(E.count_groups(m, base, DIMS))
        self.assertEqual(g[("places", EAST)], (3, 0, 1, 0, 0, 2))
        self.assertEqual(g[("places", WEST)], (1, 0, 0, 0, 1, 2))
        self.assertEqual(g[("_sessions", ())], (0, 1, 0, 0, 0, 1))
        self.assertEqual(E.bound_impacts(m, E.count_groups(m, base, DIMS), DIMS)[-1][1], "moved_in")

    def test_replay_three_headers(self):
        base = t1b_base()
        m = E.materialize(base, replay_ops(), ("replay", T1B_MS))
        ids = sorted([header_a().id, header_b().id])
        self.assertEqual(m.nominal[0].hex(), ids[0])
        self.assertFalse(m.nominal[4])
        groups = E.count_groups(m, base, DIMS)
        g = _groups_by_key(groups)
        self.assertEqual(g[("_sessions", ())], (0, 3, 0, 0, 0, 3))
        self.assertEqual(g[("places", EAST)], (3, 1, 2, 1, 0, 2))
        self.assertEqual(g[("places", WEST)], (1, 0, 0, 0, 1, 2))
        self.assertEqual(g[("places", NORTH)], (0, 1, 0, 0, 0, 1))
        self.assertEqual(g[("places", None)], (0, 0, 0, 1, 0, 0))
        bounds = E.bound_impacts(m, groups, DIMS)
        self.assertIn(((("_sessions", ())), "inserted", 2), bounds)
        swapped = E.materialize(base, replay_ops(swap=True), ("replay", T1B_MS))
        self.assertEqual(swapped.change_digest(), m.change_digest())

    def test_masked_confirm_is_listed_and_readable_is_not(self):
        base = t1b_base()
        m = E.materialize(base, confirm_ops(True), ("local", sid(header_a())))
        keys = [(t, i) for t, i, _b, _a in m.rows]
        self.assertIn(("_claims", "c-mask"), keys)
        self.assertNotIn(("_claims", "c-ok"), keys)
        self.assertNotIn(("_reports", "r1"), keys)
        g = _groups_by_key(E.count_groups(m, base, DIMS))
        self.assertEqual(g[("_claims", None)], (0, 1, 0, 0, 0, 0))

    def test_confirm_does_not_change_the_report(self):
        base = t1b_base()
        bodies = []
        for with_confirm in (True, False):
            m = E.materialize(base, confirm_ops(with_confirm), ("local", sid(header_a())))
            nominal = m.nominal
            bodies.append(E.report_body_bytes(E.build_report(
                E.build_op(nominal[3], None, "commit"),
                nominal[0],
                nominal[1],
                nominal[2],
                E.build_policy(None, None, None),
                VIEW,
                m.change_digest(),
                DB,
                groups=E.count_groups(m, base, DIMS),
                budget=m.budget(),
            )))
        self.assertEqual(bodies[0], bodies[1])

    def test_revert_with_masked_reverts(self):
        m = E.materialize({}, revert_ops(), ("local", sid(header_r())))
        self.assertEqual(m.revert_sessions, [H(0x77)])
        self.assertFalse(m.revert_semantics)
        self.assertIn(("_reverts", "66" * 32), [(t, i) for t, i, _b, _a in m.rows])

    def test_budget_184_and_the_header(self):
        m = E.materialize(budget_base(), budget_ops(), ("local", sid(header_a())))
        data = [row for row in m.rows if row[0] == "t"]
        self.assertEqual(E.budget_of(data), (3, 184))
        head = header_a()
        head_len = E.record_len(head.table, head.id, [(f.name, f.value) for f in head.fields])
        self.assertEqual(m.budget(), (4, 184 + head_len))

    def test_held_and_hidden_delete(self):
        base = budget_base()
        base[("t", "r9")] = E.Version.masked(H(0x99))
        held = E.Version.held(rec("t", "r2", [("a", "y" * 126)], 0x35))
        ops = [ins(header_a()), E.op_replace(("t", "r2"), held), E.op_delete(("t", "r9"))]
        m = E.materialize(base, ops, ("local", sid(header_a())))
        data = [row for row in m.rows if row[0] == "t"]
        self.assertEqual(E.budget_of(data), (2, 0))
        g = _groups_by_key(E.count_groups(m, base, {}))
        self.assertEqual(g[("t", None)], (0, 0, 0, 1, 1, 0))
        self.assertEqual(g[("t", ())], (2, 0, 1, 0, 0, 1))

    def test_noop_nonce_and_reinsert(self):
        base = t1b_base()
        head = ins(header_a())
        local = ("local", sid(header_a()))
        empty = E.materialize(base, [head], local)
        self.assertEqual([(t, i) for t, i, _b, _a in empty.rows], [("_sessions", header_a().id)])
        same = E.op_patch(("places", "p1"), [V.Field("region", bytes([0x99]) * 16, V.Str("east"))])
        self.assertEqual(len(E.materialize(base, [head, same], local).rows), 1)
        renonce = E.op_replace(("places", "p1"), full("places", "p1", [("region", "east"), ("name", "a")], 0x41))
        m = E.materialize(base, [head, renonce], local)
        self.assertEqual(len(m.rows), 2)
        self.assertEqual(_groups_by_key(E.count_groups(m, base, DIMS))[("places", EAST)], (3, 0, 1, 0, 0, 3))
        again = [head, E.op_delete(("places", "p1")), ins(rec("places", "p1", [("region", "east"), ("name", "a")], 0x01))]
        self.assertEqual(len(E.materialize(base, again, local).rows), 1)
        changed = [head, E.op_delete(("places", "p1")), ins(rec("places", "p1", [("region", "east"), ("name", "z")], 0x42))]
        rows = E.materialize(base, changed, local).rows
        self.assertEqual([(t, i, b is not None, a is not None) for t, i, b, a in rows if t == "places"], [("places", "p1", True, True)])
        replay_empty = E.materialize(base, [], ("replay", T1B_MS))
        self.assertTrue(replay_empty.nominal[4])
        self.assertEqual(len(replay_empty.rows), 1)

    def test_replay_confirm_does_not_change_digest_or_report(self):
        base = t1b_base()
        with_c = E.materialize(base, confirm_ops(True), ("replay", T1B_MS))
        without = E.materialize(base, confirm_ops(False), ("replay", T1B_MS))
        self.assertEqual(with_c.change_digest(), without.change_digest())
        self.assertEqual(replay_report_body(with_c, base), replay_report_body(without, base))
        declared = header("kim", "ticket-3", 0xE0, touched=[("_claims", "c-mask"), ("places", "p3")])
        for with_confirm in (True, False):
            ops = [ins(declared)] + confirm_ops(with_confirm)[1:]
            m = E.materialize(base, ops, ("replay", T1B_MS))
            self.assertFalse(m.nominal[4])
            self.assertEqual([i for t, i, _b, _a in m.rows if t == "_sessions"], [declared.id])

    def test_put_back_header_declares_nothing(self):
        base = t1b_base()
        fresh = E.materialize(base, [ins(header_a()), move_p1()], ("replay", T1B_MS))
        self.assertEqual(fresh.nominal[0], sid(header_a()))
        back = put_back(base)
        self.assertTrue(back.nominal[4])
        self.assertEqual(len([t for t, _i, _b, _a in back.rows if t == "_sessions"]), 2)
        replaced = dict(base)
        replaced[("_sessions", header_a().id)] = E.Version.full(header("kim", "ticket-1", 0xA1, touched=[("places", "p1"), ("places", "p6")], deletes=[("places", "p2", "mistake")]))
        again = E.materialize(replaced, [E.op_replace(("_sessions", header_a().id), E.Version.full(header_a())), move_p1()], ("replay", T1B_MS))
        self.assertTrue(again.nominal[4])

    def test_own_reverts_and_adopts_need_no_synthetic_header(self):
        base = t1b_base()
        head = header("kim", "ticket-4", 0xF0)
        revert = S.Revert(H(0x77), sid(head), "mistake").to_record(nonce_seq(0xF1))
        adopt = S.Adopt(H(0x78), "write", "places", "p1", None, sid(head), sid(head), None).to_record(nonce_seq(0xF2))
        for record in (revert, adopt):
            m = E.materialize(base, [ins(head), ins(record)], ("replay", T1B_MS))
            self.assertEqual(m.nominal[0], sid(head))
            self.assertEqual([t for t, _i, _b, _a in m.rows], [record.table, "_sessions"])

    def test_readable_but_broken_reverts_breaks_the_semantics(self):
        broken = rec("_reverts", "ab" * 32, [("session", "x")], 0xF3)
        ops = [ins(header_r()), ins(broken)]
        m = E.materialize({}, ops, ("local", sid(header_r())))
        self.assertFalse(m.revert_semantics)
        self.assertEqual(m.revert_sessions, [])

    def test_local_session_must_be_a_new_header(self):
        with self.assertRaises(E.E8Error):
            E.materialize(t1b_base(), [move_p1()], ("local", sid(header_a())))
        with self.assertRaises(E.E8Error):
            E.materialize(t1b_base(), [E.op_insert(("places", "p1"), E.Version.masked(H(1)))], ("replay", T1B_MS))


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--emit":
        document = {"note": NOTE, "vectors": vectors_payload()}
        json.dump(document, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        unittest.main()
