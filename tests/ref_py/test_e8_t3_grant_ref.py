# -*- coding: utf-8 -*-
"""整張憑證判定的固定案例（e8_ref.grant_decision）。

每個案例的輸入與期望寫進 e8_t3_grant_vectors.json，tests/e8_t3_grant.rs 讀同一份檔、
用 Rust 的 guard::grant 重算並逐字比對。
重產：python3 test_e8_t3_grant_ref.py --emit > e8_t3_grant_vectors.json
"""

from __future__ import annotations

import json
import os
import sys
import unittest

import cretula_ref as V
import e8_ref as E

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_FILE = os.path.join(HERE, "e8_t3_grant_vectors.json")

GRANT_ID = bytes([0x5A]) * 32
SESSION = bytes([0xAB]) * 32

O1 = "01"
O2 = "03"
M1 = "04"
M2 = "0e"
S1 = "08"

FLAGS = ("absent", "masked", "same_step", "voided", "mismatch", "expired", "expiring", "ci")


def sig(key, role, ok=True):
    return [key, role, ok]


def case(name, issued_by, sigs, limits, level=0, loss=0, used=(0, 0, 0, 0, 0), **flags):
    for k in flags:
        if k not in FLAGS:
            raise KeyError(k)
    return {
        "name": name,
        "issued_by": issued_by,
        "sigs": sigs,
        "limits": list(limits),
        "level": level,
        "loss": loss,
        "used": list(used),
        "flags": [k for k in FLAGS if flags.get(k)],
    }


OWN = sig(O1, "owner")
MNT = sig(M1, "maintainer")
MNT2 = sig(M2, "maintainer")

CASES = [
    case("small_maintainer", "maintainer", [MNT], (10000, 0, 0), used=(5, 0, 0, 0, 0)),
    case("w10001_maintainer", "maintainer", [MNT], (10001, 0, 0)),
    case("w10001_owner", "owner", [OWN], (10001, 0, 0)),
    case("w20000_owner_alone", "owner", [OWN], (20000, 0, 0)),
    case("w20001_owner_alone", "owner", [OWN], (20001, 0, 0)),
    case("w20001_owner_and_maintainer", "owner", [OWN, MNT], (20001, 0, 0)),
    case("w20001_two_maintainers", "maintainer", [MNT, MNT2], (20001, 0, 0)),
    case("w20001_owner_issued_two_maintainers", "owner", [MNT, MNT2], (20001, 0, 0)),
    case("w20001_one_owner_key_twice", "owner", [OWN, OWN], (20001, 0, 0)),
    case("w20001_two_owner_keys", "owner", [OWN, sig(O2, "owner")], (20001, 0, 0)),
    case("w20001_one_key_framed_as_both_roles", "owner", [OWN, sig(O1, "maintainer")], (20001, 0, 0)),
    case("w_from_signed_not_used", "maintainer", [MNT], (0, 0, 2000), used=(0, 0, 1, 0, 0)),
    case("w_from_signed_owner_alone", "owner", [OWN], (0, 0, 2000), used=(0, 0, 1, 0, 0)),
    case("w_from_signed_owner_pair", "owner", [OWN, MNT], (0, 0, 2000), used=(0, 0, 1, 0, 0)),
    case("big_use_small_grant", "maintainer", [MNT], (10, 0, 0), used=(50000, 0, 0, 0, 0)),
    case("w10000_level1", "maintainer", [MNT], (0, 1000, 0), level=1),
    case("w10002_level1", "maintainer", [MNT], (1, 1000, 0), level=1),
    case("d4_delete_maintainer", "maintainer", [MNT], (0, 0, 1), level=4),
    case("d4_no_delete_maintainer", "maintainer", [MNT], (10, 0, 0), level=4),
    case("d3_delete_maintainer", "maintainer", [MNT], (0, 0, 1), level=3),
    case("level5_weighs_16", "maintainer", [MNT], (625, 0, 0), level=5),
    case("level255_delete", "maintainer", [MNT], (0, 0, 1), level=255),
    case("loss50_maintainer", "maintainer", [MNT], (1, 0, 0), loss=50),
    case("loss51_maintainer", "maintainer", [MNT], (1, 0, 0), loss=51),
    case("loss51_owner", "owner", [OWN], (1, 0, 0), loss=51),
    case("bad_signature_before_role", "maintainer", [sig(M1, "maintainer", False)], (10001, 0, 0)),
    case("bad_signature_beside_good", "owner", [OWN, sig(S1, None, False)], (1, 0, 0)),
    case("unsigned", "owner", [], (1, 0, 0)),
    case("stranger_only", "owner", [sig(S1, None)], (1, 0, 0)),
    case("stranger_adds_nothing", "owner", [OWN, sig(S1, None)], (1, 0, 0)),
    case("maintainer_key_owner_issued", "owner", [MNT], (1, 0, 0)),
    case("issuer_not_a_role", "ada", [MNT], (1, 0, 0)),
    case("missing_before_all", "owner", [], (1, 0, 0), absent=True, masked=True, expired=True),
    case("masked", "owner", [OWN], (1, 0, 0), masked=True, same_step=True),
    case("same_step", "owner", [], (1, 0, 0), same_step=True),
    case("role_before_voided", "maintainer", [MNT], (10001, 0, 0), voided=True, expired=True),
    case("voided", "owner", [OWN], (1, 0, 0), voided=True, mismatch=True),
    case("mismatch", "owner", [OWN], (1, 0, 0), mismatch=True, expired=True),
    case("expired_before_exceeded", "owner", [OWN], (1, 0, 0), used=(9, 0, 0, 0, 0), expired=True, ci=True),
    case("expiring_ci", "owner", [OWN], (1, 0, 0), used=(9, 0, 0, 0, 0), expiring=True, ci=True),
    case("expiring_not_ci", "owner", [OWN], (1, 0, 0), expiring=True),
    case("at_limits", "owner", [OWN], (3, 2, 1), level=2, loss=7, used=(3, 2, 1, 2, 7)),
    case("all_five_exceeded", "owner", [OWN], (3, 2, 1), level=2, loss=7, used=(4, 3, 2, 3, 8)),
    case("two_exceeded", "owner", [OWN], (3, 2, 1), level=2, loss=7, used=(3, 3, 1, 3, 7)),
]


def decide(c):
    f = set(c["flags"])
    limits = dict(zip(("insert", "modify", "delete"), c["limits"]))
    used = c["used"]
    usage = dict(zip(("insert", "modify", "delete"), used[:3]))
    sigs = [(bytes.fromhex(k * 32), role, ok) for k, role, ok in c["sigs"]]
    return E.grant_decision(
        c["issued_by"],
        sigs,
        limits,
        usage,
        c["level"],
        c["loss"],
        present="absent" not in f,
        masked="masked" in f,
        same_step="same_step" in f,
        voided="voided" in f,
        mismatch="mismatch" in f,
        expired="expired" in f,
        expiring="expiring" in f,
        ci="ci" in f,
        op_level=used[3],
        op_loss=used[4],
    )


def expect(c):
    codes = decide(c)
    level = min(c["level"], 4)
    ins, mod, dele = c["limits"]
    w = E.grant_w(dele, mod, ins, level)
    small = E.grant_is_small(w, c["level"], dele, c["loss"])
    hex_id = GRANT_ID.hex()
    instances = [E.reason_instance(code, "_grants", None, hex_id) for code in codes]
    pending = []
    for code, inst in zip(codes, instances):
        if code.startswith("grant-exceeded-"):
            dim = code[len("grant-exceeded-"):]
            pending.append([18, [GRANT_ID.hex(), SESSION.hex(), dim.encode("ascii").hex()]])
        else:
            pending.append([20, [SESSION.hex(), E.reason_key(inst).hex()]])
    return {
        "w": w,
        "small": small,
        "codes": list(codes),
        "reasons": V.ce_encode(V.List(instances)).hex(),
        "pending": pending,
    }


def vectors_payload():
    return {
        "note": "E8-T3b grant_decision cases. Inputs: issued_by, sigs [key byte hex x32, role, math ok], "
                "signed limits [insert, modify, delete], level, loss, used [insert, modify, delete, level, loss], "
                "flags. grant id 5a x32, session ab x32. reasons = CE(List of reason instances).",
        "cases": [dict(c, expect=expect(c)) for c in CASES],
    }


class GrantVectors(unittest.TestCase):
    def test_file_is_current(self):
        with open(VECTOR_FILE, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc, vectors_payload())

    def test_names_unique(self):
        names = [c["name"] for c in CASES]
        self.assertEqual(len(names), len(set(names)))

    def test_every_code_is_reached(self):
        seen = set()
        for c in CASES:
            seen.update(expect(c)["codes"])
        want = {code for code in E.CODES if code.startswith("grant-")}
        self.assertEqual(seen, want)

    def test_spot_checks(self):
        by = {c["name"]: expect(c) for c in CASES}
        self.assertEqual(by["w_from_signed_not_used"]["w"], 30000)
        self.assertEqual(by["w_from_signed_not_used"]["codes"], ["grant-role"])
        self.assertEqual(by["big_use_small_grant"]["codes"], ["grant-exceeded-insert"])
        self.assertEqual(by["level5_weighs_16"]["w"], 10000)
        self.assertEqual(by["w10002_level1"]["w"], 10002)
        self.assertEqual(by["bad_signature_before_role"]["codes"], ["grant-bad-signature"])
        self.assertEqual(by["w20001_one_owner_key_twice"]["codes"], ["grant-role"])
        self.assertEqual(by["expired_before_exceeded"]["codes"], ["grant-expired"])
        self.assertEqual(len(by["all_five_exceeded"]["pending"]), 5)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--emit":
        sys.stdout.write(json.dumps(vectors_payload(), ensure_ascii=True, indent=1, sort_keys=True) + "\n")
        return
    unittest.main()


if __name__ == "__main__":
    main()
