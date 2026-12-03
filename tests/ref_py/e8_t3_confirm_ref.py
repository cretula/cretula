# -*- coding: utf-8 -*-
"""e8_t3_confirm_ref.py -- Confirmation decision comparison vectors.

Calls `confirmation_decision` and `quorum_ok` from `e8_ref.py` and writes each
case's input parameters and Python result as one text line for cross-checking
in `tests/e8_t3_confirm.rs`. Inputs use fixed small-table indices (reasons,
groups, keys) so both implementations construct identical confirmation bodies.

Usage (from tests/ref_py): python3 e8_t3_confirm_ref.py > e8_t3_confirm_vectors.txt
"""

from __future__ import annotations

import random
import sys

import cretula_ref as V
import e8_ref as E

# 理由實例：(代碼, 表, 維度, 目標)。
REASONS = (
    ("a13-unattributed", "places", None, None),
    ("a2-group-zeroed", "places", ["east"], None),
    ("a10-rule-loosened", "_guard", None, "detectors"),
    ("a10-trust-anchor", None, None, "trust/anchor.vtx"),
    ("a7-trust-loss", None, None, None),
    ("a11-model-residue", "places", None, "name"),
)
# 組：(表, 維度或 None)。
GROUPS = (("_sessions", ()), ("places", ("east",)), ("places", None))
SUBJECT = bytes([0xCD]) * 32
OTHER_SUBJECT = bytes([0xCE]) * 32
REPORT_SEEN = bytes([0x5E]) * 32
SHAPES = ("ok", "odd", "dup", "extra", "missing", "order", "sev0", "exp0", "neg")
DAY = 86_400_000
T0 = 1_700_000_000_000


def instance(i):
    code, table, dims, target = REASONS[i]
    return E.reason_instance(code, table, dims, target)


def rkey(i):
    return E.reason_key(instance(i))


def group(g):
    return None if g is None else GROUPS[g]


def key(n):
    return bytes([n]) * 32


def body(c):
    entries = []
    if c["shape"] == "exp0":
        entries.append(("expires_ms", V.Int(0)))
    elif c["exp"] is not None:
        entries.append(("expires_ms", V.Int(c["exp"])))
    pairs = sorted((E.bound_key(group(g), m), lim) for g, m, lim in c["bounds"])
    if c["shape"] == "neg":
        if pairs:
            pairs[0] = (pairs[0][0], -1)
        else:
            pairs = [(E.bound_key(GROUPS[0], "inserted"), -1)]
    flat = []
    for k, lim in pairs:
        flat += [V.Bytes(k), V.Int(lim)]
    if c["shape"] == "odd":
        flat.append(V.Int(0))
    bounds = ("impact_bounds_seen", V.List(flat))
    sev = ("max_severity", V.Str("none" if c["shape"] == "sev0" else c["sev"]))
    if c["shape"] == "order":
        entries += [sev, bounds]
    else:
        entries += [bounds, sev]
    acked = sorted(set(rkey(i) for i in c["acked"]))
    if c["shape"] == "dup":
        acked = acked + [acked[0]] if acked else [rkey(0), rkey(0)]
    entries.append(("reasons_acked", V.List([V.Bytes(k) for k in acked])))
    if c["shape"] != "missing":
        entries.append(("report_hash_seen", V.Bytes(REPORT_SEEN)))
    if c["shape"] == "extra":
        entries.append(("zz", V.Int(1)))
    return V.Map(entries)


def decide(c):
    try:
        d = E.confirmation_decision(
            body(c),
            SUBJECT if c["subj"] == "same" else OTHER_SUBJECT,
            SUBJECT,
            [(instance(i), eff) for i, eff in c["trig"]],
            [(group(g), m, v) for g, m, v in c["imp"]],
            c["actor"],
            verdict=c["verdict"],
            t_ms=c["t"],
            event_ms=c["ev"],
            signer_actor=c["actor"],
            signer_key=None if c["key"] is None else key(c["key"]),
            header_actors=tuple(c["hact"]),
            header_keys=tuple(key(n) for n in c["hkey"]),
            signer_is_new_key=bool(c["newkey"]),
            own_session=("_sessions", ()) if c["own"] else None,
            ci=bool(c["ci"]),
        )
        return d.status
    except ValueError:
        return "err"


def base():
    """owner 對 high 事件的有效確認；名義標頭扣 1 後只剩 places 的兩項。"""
    return {
        "exp": None,
        "sev": "high",
        "acked": [0, 1],
        "bounds": [(1, "removed", 3), (None, "loss_weight", 10)],
        "shape": "ok",
        "subj": "same",
        "verdict": "confirm",
        "trig": [(0, "low"), (1, "high")],
        "imp": [(0, "inserted", 1), (1, "removed", 3), (None, "loss_weight", 10)],
        "own": 1,
        "actor": "owner",
        "key": 1,
        "hact": ["kim"],
        "hkey": [9],
        "newkey": 0,
        "t": T0,
        "ev": T0,
        "ci": 0,
    }


def auto_base():
    c = base()
    c.update(
        {
            "sev": "low",
            "acked": [0],
            "trig": [(0, "low")],
            "actor": "automation",
            "key": 7,
            "exp": T0 + 1000,
        }
    )
    return c


def with_(c, **kw):
    out = dict(c)
    out.update(kw)
    return out


def named():
    b = base()
    a = auto_base()
    cases = [("base", b), ("auto-base", a)]
    for shape in SHAPES[1:]:
        cases.append(("shape-" + shape, with_(b, shape=shape)))
    cases += [
        ("subject", with_(b, subj="other")),
        ("unconfirmable", with_(b, verdict="reject", trig=b["trig"] + [(5, "reject")])),
        ("unconfirmable-acked", with_(b, verdict="reject", trig=b["trig"] + [(5, "reject")], acked=[0, 1, 5])),
        ("self-actor", with_(b, hact=["kim", "owner"])),
        ("self-key", with_(b, hkey=[1, 9])),
        ("self-second-header", with_(b, hact=["kim", "lee", "owner"])),
        ("new-key", with_(b, newkey=1)),
        ("role-maintainer-high", with_(b, actor="maintainer", sev="critical")),
        ("role-maintainer-claims-high", with_(b, actor="maintainer", trig=[(0, "low")], acked=[0])),
        ("role-other-actor", with_(b, actor="ada")),
        ("role-release", with_(b, actor="release")),
        ("role-automation-high", with_(a, trig=[(0, "low"), (1, "high")], acked=[0, 1])),
        ("role-none-event-other", with_(b, actor="ada", trig=[(2, "none")], acked=[])),
        ("auto-no-expiry", with_(a, exp=None)),
        ("auto-expiry-at-event", with_(a, exp=T0)),
        ("auto-expiry-event-plus-1", with_(a, exp=T0 + 1)),
        ("auto-expiry-30-days", with_(a, exp=T0 + 30 * DAY, t=T0)),
        ("auto-expiry-30-days-plus-1", with_(a, exp=T0 + 30 * DAY + 1)),
        ("auto-no-first-seen", with_(a, ev=None)),
        ("expired-at", with_(b, exp=T0 + 5, t=T0 + 5)),
        ("expired-before", with_(b, exp=T0 + 5, t=T0 + 4)),
        ("ci-expiring-exact", with_(b, exp=T0 + 3_600_000, ci=1)),
        ("ci-expiring-minus-1", with_(b, exp=T0 + 3_600_001, ci=1)),
        ("ci-expired", with_(b, exp=T0, ci=1)),
        ("reasons-missing", with_(b, acked=[0])),
        ("reasons-extra-ok", with_(b, acked=[0, 1, 4])),
        ("reasons-waived-none", with_(b, trig=b["trig"] + [(2, "none")])),
        ("severity", with_(b, sev="low")),
        ("severity-critical-ok", with_(b, sev="critical")),
        ("bounds-over", with_(b, bounds=[(1, "removed", 2), (None, "loss_weight", 10)])),
        ("bounds-missing", with_(b, bounds=[(1, "removed", 3)])),
        ("bounds-own-header-not-taken", with_(b, own=0)),
        ("bounds-two-headers", with_(b, imp=[(0, "inserted", 2), (1, "removed", 3), (None, "loss_weight", 10)])),
        ("bounds-unknown-group", with_(b, imp=b["imp"] + [(2, "changed", 1)])),
        ("bounds-unknown-group-ok", with_(b, imp=b["imp"] + [(2, "changed", 1)], bounds=b["bounds"] + [(2, "changed", 1)])),
        ("none-event", with_(b, trig=[(2, "none")], acked=[], verdict="allow")),
        # 四個雙失敗
        ("double-shape-subject", with_(b, shape="missing", subj="other")),
        ("double-subject-self", with_(b, subj="other", hact=["owner"])),
        ("double-role-expired", with_(b, actor="maintainer", sev="critical", exp=T0)),
        ("double-reasons-bounds", with_(b, acked=[0], bounds=[(1, "removed", 2)])),
    ]
    return cases


def random_case(rng):
    c = auto_base() if rng.random() < 0.2 else base()
    c["actor"] = rng.choice(("owner", "owner", "maintainer", "automation", "ada"))
    c["sev"] = rng.choice(("low", "high", "critical"))
    c["trig"] = sorted({(rng.randrange(6), rng.choice(("none", "low", "high", "critical", "reject"))) for _ in range(rng.randrange(4))})
    trig_ids = sorted({i for i, _ in c["trig"]})
    c["trig"] = [(i, max((e for j, e in c["trig"] if j == i), key=E.SEVERITY_VOCAB.index)) for i in trig_ids]
    c["acked"] = [i for i in range(6) if rng.random() < 0.5]
    c["verdict"] = "reject" if any(e == "reject" for _, e in c["trig"]) and rng.random() < 0.8 else rng.choice(("allow", "confirm"))
    c["shape"] = "ok" if rng.random() < 0.8 else rng.choice(SHAPES)
    c["subj"] = "same" if rng.random() < 0.9 else "other"
    c["own"] = rng.randrange(2)
    imp = []
    if c["own"] or rng.random() < 0.5:
        imp.append((0, "inserted", rng.randrange(1, 3)))
    for _ in range(rng.randrange(3)):
        g = rng.choice((1, 2, None))
        m = rng.choice(("inserted", "changed", "removed", "moved_in")) if g is not None else rng.choice(E.METRIC_GLOBAL)
        if any(x[0] == g and x[1] == m for x in imp):
            continue
        imp.append((g, m, rng.randrange(0, 5)))
    c["imp"] = imp
    bounds = []
    for g, m, v in imp:
        if rng.random() < 0.7:
            bounds.append((g, m, max(0, v + rng.randrange(-1, 2))))
    c["bounds"] = bounds
    c["key"] = rng.choice((1, 2, 3, None))
    c["hact"] = rng.sample(["kim", "owner", "maintainer", "automation"], rng.randrange(3))
    c["hkey"] = rng.sample([1, 2, 9], rng.randrange(2))
    c["newkey"] = 1 if rng.random() < 0.1 else 0
    c["t"] = T0 + rng.randrange(-3, 4) * 1_800_000
    c["ev"] = None if rng.random() < 0.05 else T0
    c["ci"] = rng.randrange(2)
    r = rng.random()
    if r < 0.4:
        c["exp"] = None
    elif r < 0.8:
        c["exp"] = T0 + rng.choice((-1, 0, 1, 3_600_000, 3_600_001, 5_400_000, 30 * DAY, 30 * DAY + 1))
    else:
        c["exp"] = T0 + rng.randrange(1, 10) * 1_800_000
    return c


def fmt_list(items, f):
    return ",".join(f(x) for x in items) if items else "-"


def fmt_g(g):
    return "-" if g is None else str(g)


def line_d(name, c):
    parts = [
        "D",
        name,
        "exp=%s" % ("-" if c["exp"] is None else c["exp"]),
        "sev=%s" % c["sev"],
        "acked=%s" % fmt_list(c["acked"], str),
        "bounds=%s" % fmt_list(c["bounds"], lambda x: "%s:%s:%d" % (fmt_g(x[0]), x[1], x[2])),
        "shape=%s" % c["shape"],
        "subj=%s" % c["subj"],
        "verdict=%s" % c["verdict"],
        "trig=%s" % fmt_list(c["trig"], lambda x: "%d:%s" % x),
        "imp=%s" % fmt_list(c["imp"], lambda x: "%s:%s:%d" % (fmt_g(x[0]), x[1], x[2])),
        "own=%d" % c["own"],
        "actor=%s" % c["actor"],
        "key=%s" % ("-" if c["key"] is None else c["key"]),
        "hact=%s" % fmt_list(c["hact"], str),
        "hkey=%s" % fmt_list(c["hkey"], str),
        "newkey=%d" % c["newkey"],
        "t=%d" % c["t"],
        "ev=%s" % ("-" if c["ev"] is None else c["ev"]),
        "ci=%d" % c["ci"],
    ]
    return " ".join(parts) + " => " + decide(c)


def quorum_cases(rng):
    roles = ("owner", "maintainer", "automation", "ada")
    fixed = [
        ("pair", "critical", 0, [("owner", 1, 0, 0), ("maintainer", 2, 0, 0)]),
        ("pair-body-differs", "critical", 0, [("owner", 1, 0, 0), ("maintainer", 2, 0, 1)]),
        ("pair-subject-differs", "critical", 0, [("owner", 1, 0, 0), ("maintainer", 2, 1, 0)]),
        ("two-owners", "critical", 0, [("owner", 1, 0, 0), ("owner", 3, 0, 0)]),
        ("same-key", "critical", 0, [("owner", 1, 0, 0), ("maintainer", 1, 0, 0)]),
        ("owner-only", "critical", 0, [("owner", 1, 0, 0)]),
        ("anchor-half", "critical", 1, [("maintainer", 2, 0, 0)]),
        ("anchor-half-owner-only", "critical", 1, [("owner", 1, 0, 0)]),
        ("none", "none", 0, []),
        ("low-one", "low", 0, [("automation", 4, 0, 0)]),
        ("high-none", "high", 0, []),
        ("reject", "reject", 0, [("owner", 1, 0, 0), ("maintainer", 2, 0, 0)]),
    ]
    cases = list(fixed)
    for n in range(200):
        sev = rng.choice(("none", "low", "high", "critical", "critical", "critical", "reject"))
        signers = [(rng.choice(roles), rng.randrange(1, 4), rng.randrange(2), rng.randrange(2)) for _ in range(rng.randrange(5))]
        cases.append(("rq%03d" % n, sev, rng.randrange(2), signers))
    lines = []
    for name, sev, half, signers in cases:
        got = E.quorum_ok(sev, [(r, key(k), bytes([s]), bytes([b])) for r, k, s, b in signers], anchor_owner_half=bool(half))
        lines.append(
            "Q %s sev=%s half=%d signers=%s => %d"
            % (name, sev, half, fmt_list(signers, lambda x: "%s:%d:%d:%d" % x), int(got))
        )
    return lines


def main():
    rng = random.Random(20261129)
    out = []
    for name, c in named():
        out.append(line_d(name, c))
    for n in range(600):
        out.append(line_d("r%03d" % n, random_case(rng)))
    out += quorum_cases(rng)
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
