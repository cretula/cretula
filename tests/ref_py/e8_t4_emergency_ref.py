# -*- coding: utf-8 -*-
"""e8_t4_emergency_ref.py -- Emergency freeze state transition reference vectors.

Drives `freeze_row`, `apply_freeze`, `apply_unfreeze`, and `classify_direct_edit`
in `e8_ref.py` and writes `e8_t4_emergency_vectors.json` for cross-checking in
`tests/e8_t4_emergency.rs`.

`sig_ok` is a fixture predicate representing valid signature math over the row's
reason and epoch by an owner, maintainer, or automation key. Signature bytes here
are deterministic placeholders distinguishing signers and messages; Rust tests use
real signatures and compare frozen/epoch/reason/signer while `enc_*` vectors check
exact encoding bytes.

Usage: cd tests/ref_py && python3 e8_t4_emergency_ref.py
"""

from __future__ import annotations

import hashlib
import json
import os

import cretula_ref as V
import e8_ref as E

SIGNERS = ("owner", "maintainer", "automation", "release", "stranger")
ALLOWED = ("owner", "maintainer", "automation")
KEY_BYTE = {"owner": 0x61, "maintainer": 0x62, "automation": 0x63, "release": 0x64, "stranger": 0x65}
ROLE_OF = {"owner": "owner", "maintainer": "maintainer", "automation": "automation", "release": "release", "stranger": None}
REASON = "ops-halt"
OTHER = "disk-full"
MAX = V.I64_MAX


def key_of(signer):
    return bytes([KEY_BYTE[signer]]) * 32


def signer_of(key):
    for name in SIGNERS:
        if key_of(name) == key:
            return name
    raise ValueError("unknown key")


def sig_of(signer, reason, epoch, good):
    text = "%s/%s/%d/%s" % (signer, reason, epoch, "good" if good else "bad")
    return (key_of(signer), hashlib.sha512(text.encode("utf-8")).digest())


def frozen(epoch, reason=REASON, signer="owner", good=True):
    return ("frozen", epoch, reason, signer, good)


def opened(epoch):
    return ("open", epoch)


def as_row(spec):
    """規格 → e8_ref.FreezeRow；None 是沒有這一列。"""
    if spec is None:
        return None
    if spec[0] == "open":
        return E.FreezeRow(False, spec[1], None, None)
    _, epoch, reason, signer, good = spec
    return E.FreezeRow(True, epoch, reason, sig_of(signer, reason, epoch, good))


def as_map(spec):
    if spec is None:
        return None
    if spec == "garbled":
        return V.Map([("frozen", V.Int(1)), ("freeze_epoch", V.Int(2)), ("reason", V.NULL), ("sig", V.NULL)])
    if spec[0] == "badkey":
        # 31-byte public key violates the signature shape, so E.freeze_row rejects it; construct the candidate map directly.
        _, epoch = spec
        sig_v = V.Map([("key", V.Bytes(b"\x61" * 31)), ("sig", V.Bytes(b"\x00" * 64))])
        return V.Map([("frozen", V.Bool(True)), ("freeze_epoch", V.Int(epoch)), ("reason", V.Str(REASON)), ("sig", sig_v)])
    row = as_row(spec)
    return E.freeze_row(row.frozen, row.epoch, row.reason, row.sig)


def sig_ok(spec):
    if not isinstance(spec, tuple) or spec[0] != "frozen":
        return False
    _, _epoch, _reason, signer, good = spec
    return good and signer in ALLOWED


def desc(row):
    if isinstance(row, V.Map):
        row = E.parse_freeze_row(row)
    if not row.frozen:
        return "0/%d/-/-" % row.epoch
    return "1/%d/%s/%s" % (row.epoch, row.reason, signer_of(row.sig[0]))


def run(fn):
    try:
        out = fn()
    except E.E8Error as e:
        return "error:%s" % e.kind.lower()
    except V.LimitError:
        return "error:limit"
    kind, value = out
    if kind == "reject":
        return "reject:%s" % value
    return "%s:%s" % (kind, desc(value))


# (名稱, 步前列, 原因, 世代, 簽署者, 簽章對不對)
FREEZE_CASES = [
    ("af_absent_e0_owner", None, REASON, 0, "owner", True),
    ("af_open3_e3_automation", opened(3), REASON, 3, "automation", True),
    ("af_open3_e3_maintainer", opened(3), REASON, 3, "maintainer", True),
    ("af_open3_e2_owner", opened(3), REASON, 2, "owner", True),
    ("af_open3_e4_owner", opened(3), REASON, 4, "owner", True),
    ("af_frozen3_same_automation", frozen(3), REASON, 3, "automation", True),
    ("af_frozen3_other_reason_owner", frozen(3), OTHER, 3, "owner", True),
    ("af_frozen3_badsig_automation", frozen(3), REASON, 3, "automation", False),
    ("af_frozen3_release", frozen(3), REASON, 3, "release", True),
    ("af_frozen3_stranger", frozen(3), REASON, 3, "stranger", True),
    ("af_frozen3_e2_owner", frozen(3), REASON, 2, "owner", True),
    ("af_open3_badsig_owner", opened(3), REASON, 3, "owner", False),
    ("af_open3_release", opened(3), REASON, 3, "release", True),
    ("af_open3_badsig_release", opened(3), REASON, 3, "release", False),
    ("af_open3_bad_reason_owner", opened(3), "BAD!", 3, "owner", True),
    ("af_open3_negative_owner", opened(3), REASON, -1, "owner", True),
]

# (名稱, 步前列, 解凍者角色)
UNFREEZE_CASES = [
    ("uf_frozen3_owner", frozen(3), "owner"),
    ("uf_frozen3_maintainer", frozen(3), "maintainer"),
    ("uf_frozen3_automation", frozen(3), "automation"),
    ("uf_frozen3_release", frozen(3), "release"),
    ("uf_open3_owner", opened(3), "owner"),
    ("uf_absent_owner", None, "owner"),
    ("uf_open3_automation", opened(3), "automation"),
    ("uf_frozenmax_owner", frozen(MAX), "owner"),
]

# (名稱, 步前有效列, 步後列)
DIRECT_CASES = [
    ("cd_absent_absent", None, None),
    ("cd_absent_freeze0_owner", None, frozen(0)),
    ("cd_absent_freeze0_automation", None, frozen(0, signer="automation")),
    ("cd_absent_freeze0_release", None, frozen(0, signer="release")),
    ("cd_absent_freeze0_badsig", None, frozen(0, good=False)),
    ("cd_absent_freeze1_owner", None, frozen(1)),
    ("cd_absent_open1", None, opened(1)),
    ("cd_open2_freeze2_owner", opened(2), frozen(2)),
    ("cd_open2_freeze1_owner", opened(2), frozen(1)),
    ("cd_open2_freeze3_owner", opened(2), frozen(3)),
    ("cd_open2_deleted", opened(2), None),
    ("cd_open2_same", opened(2), opened(2)),
    ("cd_open2_open3", opened(2), opened(3)),
    ("cd_open2_open1", opened(2), opened(1)),
    ("cd_frozen2_unfreeze3", frozen(2), opened(3)),
    ("cd_frozen2_open4", frozen(2), opened(4)),
    ("cd_frozen2_open2", frozen(2), opened(2)),
    ("cd_frozen2_same", frozen(2), frozen(2)),
    ("cd_frozen2_other_signer", frozen(2), frozen(2, signer="maintainer")),
    ("cd_frozen2_other_reason", frozen(2), frozen(2, reason=OTHER)),
    ("cd_frozen2_freeze3", frozen(2), frozen(3)),
    ("cd_frozen2_deleted", frozen(2), None),
    ("cd_frozenmax_openmax", frozen(MAX), opened(MAX)),
    ("cd_open3_old_epoch_freeze2", opened(3), frozen(2)),
    ("cd_open2_garbled", opened(2), "garbled"),
    ("cd_open2_badkey", opened(2), ("badkey", 2)),
]

# (名稱, 列)：位元組比對用的固定簽章（與 test_e8_ref.py 的 SIG 同）。
SIG = (b"\x51" * 32, b"\x52" * 32 + b"\x53" * 32)
ENCODE_CASES = [
    ("enc_frozen7", (True, 7, REASON, SIG)),
    ("enc_frozen0", (True, 0, OTHER, SIG)),
    ("enc_open1", (False, 1, None, None)),
    ("enc_openmax", (False, MAX, None, None)),
]


def vectors():
    out = {}
    for name, before, reason, epoch, signer, good in FREEZE_CASES:
        out[name] = run(
            lambda: E.apply_freeze(
                as_map(before),
                reason,
                epoch,
                sig_of(signer, reason, epoch, good),
                good,
                ROLE_OF[signer],
            )
        )
    for name, before, role in UNFREEZE_CASES:
        out[name] = run(lambda: E.apply_unfreeze(as_map(before), role))
    for name, before, after in DIRECT_CASES:
        out[name] = E.classify_direct_edit(as_map(before), as_map(after), sig_ok(after))
    for name, (fr, epoch, reason, sig) in ENCODE_CASES:
        out[name] = V.ce_encode(E.freeze_row(fr, epoch, reason, sig)).hex()
    return out


def main():
    data = {
        "note": "e8_t4_emergency_ref.py: e8_ref freeze fixtures, case by case, for tests/e8_t4_emergency.rs",
        "vectors": vectors(),
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "e8_t4_emergency_vectors.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True))
        f.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
