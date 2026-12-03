# -*- coding: utf-8 -*-
"""Vectors and procedure checks for the trust-snapshot reference."""

from __future__ import annotations

import inspect
import json
import os
import unittest

import e4t3_ref as R

HERE = os.path.dirname(os.path.abspath(__file__))
DOC = json.load(open(os.path.join(HERE, "e4t3_vectors.json"), encoding="utf-8"))


def _reasons(judged):
    return {n: why for n, why in judged.reason.items()}


def _norm_writers(raw):
    out = {}
    for table, rid, fam in raw:
        out[(table, rid)] = "unknown" if fam is None else frozenset(fam)
    return out


class Vectors(unittest.TestCase):
    def test_vector_count_and_prefix(self):
        self.assertGreaterEqual(len(DOC["vectors"]), 60)
        self.assertEqual(DOC["prefix"], "cretula")
        self.assertEqual(R.PREFIX, b"cretula")
        self.assertEqual(R.DOM_CLAIM, b"cretula/v1/claim\0")
        self.assertEqual(R.DOM_CLAIM_SIG, b"cretula/v1/claim-sig\0")
        self.assertEqual(R.DOM_GRANT, b"cretula/v1/grant\0")
        self.assertTrue(R.DOM_CLAIM.startswith(b"cretula/v1/"))
        self.assertEqual(len(R.REASONS), 9)

    def test_each_vector(self):
        reason_diffs = []
        seal_diffs = []
        for raw in DOC["vectors"]:
            name = raw["name"]
            snap = R.load_snapshot(raw)
            design = R.judge(snap, model="design")
            harness = R.judge(snap, model="harness")
            expect = raw["expect"]
            if "structural" in expect:
                self.assertEqual(design.structural, expect["structural"], name)
                self.assertEqual(harness.structural, expect["structural"], name)
                self.assertEqual(design.reason, {}, name)
                continue
            self.assertIsNone(design.structural, name)
            self.assertIsNone(harness.structural, name)
            got = {str(n): why for n, why in design.reason.items()}
            if "reason" in expect:
                self.assertEqual(got, {str(k): v for k, v in expect["reason"].items()}, name)
                for why in design.reason.values():
                    self.assertTrue(why is None or why in R.REASONS, name)
            if design.reason != harness.reason:
                reason_diffs.append(name)
                self.assertIn("harness_reason", expect, name)
                hgot = {str(n): why for n, why in harness.reason.items()}
                self.assertEqual(hgot, {str(k): v for k, v in expect["harness_reason"].items()}, name)
            else:
                self.assertNotIn("harness_reason", expect, name)
            if "batch_covers" in expect:
                self.assertEqual(sorted(design.batch_covers), sorted(expect["batch_covers"]), name)
                if "harness_batch_covers" in expect:
                    self.assertEqual(sorted(harness.batch_covers), sorted(expect["harness_batch_covers"]), name)
                else:
                    self.assertEqual(design.batch_covers, harness.batch_covers, name)
            if "carry_covers" in expect:
                self.assertEqual(sorted(design.carry_covers), sorted(expect["carry_covers"]), name)
            if "check_batch" in expect:
                got_c = {str(n): ("ok" if why is None else why) for n, why in design.check_batch.items()}
                self.assertEqual(got_c, {str(k): v for k, v in expect["check_batch"].items()}, name)
            if "effective" in expect:
                got_e = {str(n): flag for n, flag in design.batch_seal_ok.items()}
                self.assertEqual(got_e, {str(k): v for k, v in expect["effective"].items()}, name)
                for n, flag in expect["effective"].items():
                    code = expect.get("check_batch", {}).get(n)
                    if code == "bad-scope" and flag is True:
                        seal_diffs.append(name)
            if "facts" in expect:
                by_n = {row["n"]: row for row in design.facts}
                for n, want in expect["facts"].items():
                    got_f = by_n[int(n)]
                    for key, value in want.items():
                        self.assertEqual(got_f[key], value, "%s fact %s" % (name, n))
            if "writers" in expect:
                self.assertEqual(design.writers, _norm_writers(expect["writers"]), name)
            for pair in expect.get("writers_absent", []):
                self.assertNotIn(tuple(pair), design.writers, name)
                self.assertEqual(R.writers_for(snap, pair[0], pair[1]), frozenset(), name)
        self.assertEqual(sorted(reason_diffs), sorted(DOC["comparison"]["reason_only"]))
        self.assertEqual(
            sorted(set(seal_diffs)),
            sorted(DOC["comparison"]["check_batch_stricter_than_harness_effective"]),
        )

    def test_shuffle_does_not_change_reasons(self):
        raw = next(v for v in DOC["vectors"] if v["name"] == "retracted-over-superseded")
        snap = R.load_snapshot(raw)
        rev = R.Snapshot(
            as_of_ms=snap.as_of_ms,
            actors=snap.actors,
            anchor=snap.anchor,
            claims=tuple(reversed(snap.claims)),
            batches=snap.batches,
            seals=snap.seals,
            sessions=snap.sessions,
            reverts=snap.reverts,
            adopts=snap.adopts,
            suspends=snap.suspends,
            held=snap.held,
        )
        self.assertEqual(R.judge(snap).reason, R.judge(rev).reason)

    def test_first_seen_zero_is_the_same_split(self):
        snap = R.load_snapshot({
            "claims": [{"n": 10, "kind": "audit", "actor": "ada", "sig": ["ok", 2], "first_seen_ms": 0}],
        })
        self.assertIsNone(R.judge(snap, model="design").reason[10])
        self.assertEqual(R.judge(snap, model="harness").reason[10], "malformed")

    def test_suspends_not_read_by_the_judge(self):
        for fn in (R.judge, R.base_reason, R.covers, R.shape_reason, R.purge_step, R.gate_observe):
            self.assertNotIn(".suspends", inspect.getsource(fn))

    def test_reason_code_stricter_than_copied_code_re(self):
        self.assertTrue(R.CODE_RE.fullmatch("a1"))
        self.assertFalse(R.reason_code("a1"))
        self.assertTrue(R.reason_code("bad-sig"))

    def test_family_and_role(self):
        snap = R.load_snapshot({"claims": []})
        self.assertEqual(R.family_of(snap, "ada"), "ed")
        self.assertEqual(R.role_of(snap, "ada"), "reviewer")
        self.assertIsNone(R.family_of(snap, "automation"))
        self.assertIsNone(R.family_of(snap, "owner"))
        self.assertIsNone(R.role_of(snap, "owner"))

    def test_ceiling_does_not_change_counts(self):
        snap = R.load_snapshot({
            "as_of_ms": 1500,
            "claims": [{
                "n": 10, "kind": "confirm", "actor": "automation", "sig": ["ok", 9],
                "first_seen_ms": 1000, "body": {"expires_ms": 2000},
            }],
        })
        self.assertIsNone(R.judge(snap).reason[10])
        self.assertFalse(R.within_ceiling("automation", "high"))
        self.assertTrue(R.within_ceiling("automation", "low"))
        self.assertTrue(R.within_ceiling("owner", "high"))
        self.assertFalse(R.within_ceiling("owner", "critical"))
        self.assertFalse(R.within_ceiling("ada", "low"))
        self.assertNotIn("over-ceiling", R.REASONS)

    def test_grant_signature_layer(self):
        def sig(key, role, ok=True):
            return {"math_ok": ok, "key": key, "role": role}

        g = R.grant_status
        self.assertEqual(g("maintainer", [], False), "grant-unsigned")
        self.assertEqual(g("maintainer", [sig(4, "maintainer"), sig(14, "maintainer", False)], False), "grant-bad-signature")
        self.assertIsNone(g("maintainer", [sig(4, "maintainer")], False))
        self.assertEqual(g("maintainer", [sig(4, "maintainer")], True), "grant-role")
        self.assertEqual(g("maintainer", [sig(4, "maintainer"), sig(4, "maintainer")], True), "grant-role")
        # Two maintainers never pass a grant needing a second signer.
        self.assertEqual(g("maintainer", [sig(4, "maintainer"), sig(14, "maintainer")], True), "grant-role")
        self.assertIsNone(g("owner", [sig(1, "owner")], False))
        self.assertEqual(g("owner", [sig(1, "owner")], True), "grant-role")
        self.assertEqual(g("owner", [sig(1, "owner"), sig(1, "owner")], True), "grant-role")
        self.assertEqual(g("owner", [sig(1, "owner"), sig(5, "owner")], True), "grant-role")
        self.assertIsNone(g("owner", [sig(1, "owner"), sig(4, "maintainer")], True))
        self.assertEqual(g("owner", [sig(4, "maintainer")], False), "grant-role")
        self.assertIsNone(g("maintainer", [sig(4, "maintainer"), sig(2, "actor")], False))
        self.assertEqual(g("maintainer", [sig(9, "automation")], False), "grant-role")
        self.assertEqual(g("owner", [sig(5, None)], False), "grant-role")
        self.assertEqual(g("owner", [sig(4, "maintainer", False)], False), "grant-bad-signature")
        self.assertEqual(g("ada", [sig(2, "actor")], False), "grant-role")
        for code in ("grant-unsigned", "grant-bad-signature", "grant-role"):
            self.assertNotIn(code, R.REASONS)

    def test_carry_takes_only_a_revoked_key(self):
        def sig(ok=True):
            return {"math_ok": ok}

        st = R.carry_standing
        self.assertEqual(st(True, None), "counted")
        self.assertEqual(st(False, "key-revoked"), "key-revoked")
        self.assertEqual(st(False, "no-such-code"), "not-carried")
        self.assertEqual(st(False, None), "not-carried")
        self.assertTrue(R.carry_grant_ok("counted", [sig()]))
        self.assertFalse(R.carry_grant_ok("not-carried", [sig()]))
        self.assertFalse(R.carry_grant_ok("key-revoked", [sig()]))
        self.assertFalse(R.carry_grant_ok("counted", [sig(), sig(False)]))
        self.assertFalse(R.carry_grant_ok("counted", []))
        carry = {
            "batches": [{"n": 100, "actor": "owner", "items": [{"table": "_claims", "row": 11, "hash": 11}]}],
            "seals": [{"n": 200, "scope": "carry", "root": 100, "actor": "owner", "sig": ["ok", 1]}],
        }
        same_step = R.load_snapshot(dict(carry, claims=[
            {"n": 11, "kind": "confirm", "actor": "ada", "sig": ["ok", 7], "body": {}},
        ]))
        self.assertEqual(R.judge(same_step).carry_covers, {11})
        self.assertIsNone(R.judge(same_step).reason[11])
        stamp = R.gate_stamp(same_step, R.trust_of(same_step), 11, 1000)
        self.assertEqual(stamp, R.GateStamp(False, "key-revoked", 1000))

    def test_void_object(self):
        digest = "ab" * 32
        for name, code in R.OBJECT_KINDS.items():
            snap = R.load_snapshot({"claims": [{
                "n": 10, "kind": "void", "actor": "owner", "sig": ["ok", 1],
                "subject": ["key", "void", "%s:%s" % (name, digest)], "body": {},
            }]})
            self.assertIsNone(R.judge(snap).reason[10])
            self.assertEqual(R.void_object(snap.claims[0]), (code, digest))
        audit = R.load_snapshot({"claims": [{
            "n": 10, "kind": "void", "actor": "owner", "sig": ["ok", 1],
            "subject": ["key", "void", "audit:" + digest], "body": {},
        }]})
        self.assertIsNone(R.judge(audit).reason[10])
        self.assertIsNone(R.void_object(audit.claims[0]))

    def test_stamp_freezes_one_to_five(self):
        snap = R.load_snapshot({
            "reverts": [3],
            "claims": [
                {"n": 10, "kind": "confirm", "actor": "ada", "sig": ["ok", 2], "body": {"expires_ms": 100}},
                {"n": 11, "kind": "retract", "actor": "ada", "sig": ["ok", 2], "session": 4,
                 "subject": ["claim", 10], "supersedes": 10, "body": {"reason": "noise"}},
            ],
        })
        stamp = R.gate_stamp(snap, R.trust_of(snap), 10, 1000)
        self.assertEqual(stamp, R.GateStamp(True, None, 1000))
        self.assertEqual(R.live_reason(snap.claims[0], [3], [snap.claims[1]], 50), "session-reverted")
        self.assertEqual(R.live_reason(snap.claims[0], [], [snap.claims[1]], 50), "retracted")
        self.assertEqual(R.live_reason(snap.claims[0], [4], [snap.claims[1]], 50), None)
        self.assertEqual(R.live_reason(snap.claims[0], [4], [snap.claims[1]], 100), "confirmation-expired")
        with self.assertRaises(ValueError):
            R.gate_stamp(snap, R.trust_of(snap), 10, 0)
        auto = R.load_snapshot({"claims": [
            {"n": 10, "kind": "confirm", "actor": "automation", "sig": ["ok", 9], "first_seen_ms": None,
             "body": {"expires_ms": 1000 + R.AUTOMATION_CONFIRM_MAX_MS}},
        ]})
        self.assertTrue(R.gate_stamp(auto, R.trust_of(auto), 10, 1000).counts)
        self.assertEqual(R.gate_stamp(auto, R.trust_of(auto), 10, 999).reason, "malformed")

    def test_gate_once_keeps_the_first_view(self):
        claim = {
            "n": 10, "kind": "confirm", "actor": "ada", "sig": ["ok", 20],
            "body": {"expires_ms": 10**12},
        }
        gate = R.load_snapshot({"claims": [claim], "actors": [
            {"name": "ada", "family": "ed", "role": "reviewer", "keys": [2], "revoked": []},
        ]})
        later = R.load_snapshot({"claims": [claim], "actors": [
            {"name": "ada", "family": "ed", "role": "reviewer", "keys": [2, 20], "revoked": []},
        ]})
        book = R.gate_observe({}, gate, R.trust_of(gate), 1000)
        self.assertFalse(book[10].counts)
        self.assertEqual(book[10].reason, "bad-signature")
        self.assertIsNone(R.judge(later).reason[10])
        again = R.gate_observe(book, later, R.trust_of(later), 2000)
        self.assertFalse(again[10].counts)
        self.assertEqual(again[10].event_ms, 1000)
        promoted = R.carry_promote(dict(again), 10, "confirm")
        self.assertTrue(promoted.counts)
        self.assertIsNone(promoted.reason)
        purge = R.load_snapshot({"claims": [{
            "n": 30, "kind": "purge", "actor": "owner", "sig": ["ok", 8],
            "subject": ["change", 12],
            "body": {"reason": "noise", "targets": [["notes", "n1", 11]]},
        }]})
        pbook = R.gate_observe({}, purge, R.trust_of(purge), 1000)
        self.assertFalse(pbook[30].counts)
        self.assertFalse(R.carry_promote(dict(pbook), 30, "purge").counts)

    def test_purge_step(self):
        ok = R.GateStamp(True, None, 1000)
        no = R.GateStamp(False, "bad-signature", 1000)
        owner_keys = {1}

        def may_sign(key):
            return key in owner_keys

        def hold(n, targets, signer=1, stamp=ok):
            return {"purge": n, "targets": [("notes", "n%d" % h, h) for h in targets], "signer": signer, "stamp": stamp}

        def retract(n, target, actor="owner", signer=1, session=4, stamp=ok):
            return {"id": n, "target": target, "actor": actor, "signer": signer, "session": session, "stamp": stamp}

        def rec(*hs):
            return {h: ("record", "notes", "n%d" % h) for h in hs}

        def run(open_holds, arrived, retracts, reverted, may_sign_owner, state_of):
            return R.purge_step(open_holds, arrived, [], retracts, reverted, may_sign_owner, state_of)

        def by(result, n):
            return next(row for row in result["outcomes"] if row["purge"] == n)

        a, b = hold(30, [11, 12]), hold(32, [12])
        step = run([a, b], [], [retract(31, 30)], [], may_sign, rec(11))
        self.assertEqual(by(step, 30)["targets"], [(11, "visible"), (12, "still-held")])
        self.assertEqual(step["hidden"], {12})
        step = run([a, b], [], [retract(31, 30)], [], may_sign, {11: "masked"})
        self.assertEqual(by(step, 30)["targets"], [(11, "stay-masked"), (12, "still-held")])
        p = hold(30, [11])
        for bad in (retract(31, 30, signer=None), retract(31, 30, actor="ada"), retract(31, 30, stamp=None),
                    retract(31, 30, stamp=no), retract(31, 30, signer=7)):
            step = run([p], [], [bad], [], may_sign, rec(11))
            self.assertEqual(by(step, 30)["action"], "mask")
        step = run([p], [], [retract(31, 30)], [4], may_sign, rec(11))
        self.assertEqual(by(step, 30), {"purge": 30, "action": "mask", "targets": [(11, "mask")], "closed": True})
        step = run([], [p], [retract(31, 30)], [], may_sign, rec(11))
        self.assertEqual(by(step, 30)["action"], "release")
        self.assertEqual(step["open"], [])
        three = hold(40, [11, 12, 13])
        step = run([], [three], [], [], may_sign, rec(11, 12))
        self.assertFalse(by(step, 40)["closed"])
        self.assertEqual(by(step, 40)["targets"], [(11, "mask"), (12, "mask"), (13, "waiting")])
        step = run(step["open"], [], [], [], may_sign, {11: "masked", 12: "masked", 13: rec(13)[13]})
        self.assertTrue(by(step, 40)["closed"])
        late = hold(50, [11], signer=3)
        step = run([late], [], [], [], may_sign, rec(11))
        self.assertEqual(by(step, 50)["why"], "signer-revoked")
        forged = hold(60, [11], signer=2, stamp=R.GateStamp(False, "malformed", 1000))
        step = run([], [forged], [], [], may_sign, rec(11))
        self.assertEqual((by(step, 60)["action"], by(step, 60)["why"]), ("hold", "unauthorized"))
        self.assertEqual(step["hidden"], {11})
        step = run(step["open"], [], [retract(61, 60)], [], may_sign, rec(11))
        self.assertEqual(by(step, 60)["action"], "release")
        # A released purge passed again after its retraction's session is
        # reverted: the closed set keeps it closed; without it, it masks.
        again = R.purge_step([], [p], [30], [retract(31, 30)], [4], may_sign, rec(11))
        self.assertEqual((again["outcomes"], again["open"], again["hidden"]), ([], [], set()))
        reopened = R.purge_step([], [p], [], [retract(31, 30)], [4], may_sign, rec(11))
        self.assertEqual(by(reopened, 30)["action"], "mask")
        # An open entry wins over a second arrival of the same purge.
        held = hold(30, [11], stamp=no)
        step = run([held], [p], [], [], may_sign, rec(11))
        self.assertEqual((by(step, 30)["action"], by(step, 30)["why"]), ("hold", "unauthorized"))
        odd = {11: ("record", "notes", "other"), 12: "other"}
        step = run([], [hold(70, [11, 12])], [], [], may_sign, odd)
        self.assertEqual(by(step, 70)["targets"], [(11, "target-mismatch"), (12, "target-mismatch")])
        self.assertFalse(by(step, 70)["closed"])

    def test_automation_window_overflow_is_limit(self):
        edge = R.I64_MAX - R.AUTOMATION_CONFIRM_MAX_MS
        self.assertTrue(R.automation_expiry_ok(edge, R.I64_MAX))
        self.assertFalse(R.automation_expiry_ok(edge, edge))
        with self.assertRaises(ValueError) as caught:
            R.automation_expiry_ok(edge + 1, R.I64_MAX)
        self.assertIn("automation window", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
