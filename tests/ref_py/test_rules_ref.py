"""Truth tables, boundaries, and the fixed-seed case corpus for rules_ref.

Run: python3 test_rules_ref.py
That writes rules_cases.json beside this file and then runs the checks.
"""

from __future__ import annotations

import json
import os
import random
import unittest

from rules_ref import (
    FAIL,
    LIMIT,
    PASS,
    UNKNOWN,
    all_truth,
    any_truth,
    grade_case,
    negate,
    validate,
)

SEED = 20261128


def hid(n: int) -> str:
    return f"{n:064x}"


def V_null():
    return {"t": "null"}


def V_bool(value):
    return {"t": "bool", "v": value}


def V_int(value):
    return {"t": "int", "v": value}


def V_num(value):
    return {"t": "num", "v": value}


def V_str(value):
    return {"t": "str", "v": value}


def V_list(items):
    return {"t": "list", "v": items}


def V_map(pairs):
    return {"t": "map", "v": pairs}


def slot(value):
    return {"slot": "value", "value": value}


def unread_slot():
    return {"slot": "unreadable"}


def N(op, truth, code, children=None, claims=None):
    return {
        "op": op,
        "truth": truth,
        "code": code,
        "claims": list(claims or []),
        "children": list(children or []),
    }


def LV(i, name, tree):
    return {"id": i, "name": name, "node": tree}


def graded(level, name, levels, flags=None):
    return {
        "outcome": "graded",
        "level": level,
        "name": name,
        "levels": levels,
        "flags": flags or [],
    }


def fault(name):
    return {"outcome": "policy_fault", "fault": name}


def rec(fields=None, refs=None, readable=True, pins=None, refs_unreadable=None, pins_unreadable=False, content=None):
    return {
        "table": "t",
        "id": "i",
        "hash": content or hid(1),
        "readable": readable,
        "fields": fields or {},
        "refs": refs or {},
        "refs_unreadable": refs_unreadable or [],
        "pins": pins or [],
        "pins_unreadable": pins_unreadable,
    }


def pol(req, flags=None, consts=None, extra=None):
    levels = [{"id": 0, "name": "D0"}, {"id": 1, "name": "D1", "require": req}]
    if extra:
        for index, cond in enumerate(extra, start=2):
            levels.append({"id": index, "name": f"D{index}", "require": cond})
    return {"version": 1, "levels": levels, "flags": flags or [], "consts": consts or {}}


def field(path, cmp, value):
    return {"op": "field", "path": path, "cmp": cmp, "value": value}


def nofield(path, eq):
    return {"op": "nofield", "path": path, "eq": eq}


def count(path, ge, le):
    return {"op": "count", "path": path, "ge": ge, "le": le}


def upstream():
    return {"op": "upstream"}


def claim_cond(**kw):
    base = {
        "op": "claim",
        "kind": "audit",
        "bound": "content",
        "eq": [["result", V_str("pass")]],
        "spec_eq": None,
        "family_not_writer": False,
        "not_in_batch_with": None,
        "count_ge": 1,
        "distinct_families": None,
    }
    base.update(kw)
    return base


def cl(n, kind, ms, subject, body=None, actor="ann", counts=True, readable=True, batches=None, spec=None):
    return {
        "id": hid(n),
        "kind": kind,
        "actor": actor,
        "valid_ms": ms,
        "subject": subject,
        "body": body or [],
        "spec": spec,
        "counts": counts,
        "readable": readable,
        "batches": batches or [],
    }


def ver(content=None, table="t"):
    return {"type": "version", "table": table, "id": "i", "hash": content or hid(1)}


def key(ns, name):
    return {"type": "key", "ns": ns, "key": name}


def sub_claim(n):
    return {"type": "claim", "id": hid(n)}


def sub_batch(n):
    return {"type": "batch", "id": hid(n)}


def pin(table, name, content):
    return {"table": table, "id": name, "hash": content}


def up(table, name, state):
    return {"table": table, "id": name, "state": state}


def case(cid, policy, expect, record=None, claims=None, claims_unreadable=False, writers=None, actors=None, upstream_rows=None):
    return {
        "id": cid,
        "policy": policy,
        "record": record if record is not None else rec(),
        "claims": claims or [],
        "claims_unreadable": claims_unreadable,
        "writers": writers or {"status": "families", "names": []},
        "actors": actors or {},
        "upstream": upstream_rows or [],
        "expect": expect,
    }


def fam(names):
    return {"status": "families", "names": names}


ACTORS = {
    "ann": {"family": "acme", "role": "reviewer"},
    "bob": {"family": "beta", "role": "author"},
    "cy": {"family": "acme", "role": "reviewer"},
}


def literal_cases():
    n1 = {"n": slot(V_int(1))}
    n2 = {"n": slot(V_int(2))}
    nnull = {"n": slot(V_null())}
    nunread = {"n": unread_slot()}
    sunread = {"s": unread_slot()}
    out = []

    out.append(case("H-off", None, {"outcome": "off"}))
    out.append(case("H-unreadable", pol(field("n", "eq", V_int(1))), {"outcome": "unreadable"}, record=rec(readable=False)))
    d0 = {"version": 1, "levels": [{"id": 0, "name": "D0"}], "flags": [], "consts": {}}
    out.append(case("H-d0", d0, graded(0, "D0", [])))

    out.append(case("H-not-of-fail", pol({"op": "not", "arg": field("n", "eq", V_int(1))}), graded(1, "D1", [LV(1, "D1", N("not", PASS, PASS, [N("field", FAIL, "absent")]))])))
    out.append(case("H-not-of-pass", pol({"op": "not", "arg": field("n", "eq", V_int(1))}), graded(0, "D0", [LV(1, "D1", N("not", FAIL, FAIL, [N("field", PASS, PASS)]))]), record=rec(n1)))
    out.append(case("H-not-of-unknown", pol({"op": "not", "arg": field("n", "eq", V_int(1))}), graded(0, "D0", [LV(1, "D1", N("not", UNKNOWN, UNKNOWN, [N("field", UNKNOWN, "unread")]))]), record=rec(nunread)))

    out.append(case("H-all-empty", pol({"op": "all", "args": []}), graded(1, "D1", [LV(1, "D1", N("all", PASS, PASS))])))
    out.append(case("H-any-empty", pol({"op": "any", "args": []}), graded(0, "D0", [LV(1, "D1", N("any", FAIL, FAIL))])))
    out.append(case("H-or-empty", pol({"op": "or", "args": []}), graded(0, "D0", [LV(1, "D1", N("any", FAIL, FAIL))])))
    both = {"op": "and", "args": [field("n", "eq", V_int(1)), field("n", "eq", V_int(1))]}
    passed = N("field", PASS, PASS)
    out.append(case("H-and-pass", pol(both), graded(1, "D1", [LV(1, "D1", N("all", PASS, PASS, [passed, passed]))]), record=rec(n1)))
    absorb = {"op": "and", "args": [field("n", "eq", V_int(1)), nofield("s", V_int(1))]}
    out.append(case("H-and-fail-absorbs-unknown", pol(absorb), graded(0, "D0", [LV(1, "D1", N("all", FAIL, FAIL, [N("field", FAIL, "mismatch"), N("nofield", UNKNOWN, "unread")]))]), record=rec({"n": slot(V_int(2)), "s": unread_slot()})))
    out.append(case("H-all-unknown", pol({"op": "all", "args": [field("n", "eq", V_int(1)), nofield("s", V_int(1))]}), graded(0, "D0", [LV(1, "D1", N("all", UNKNOWN, UNKNOWN, [N("field", PASS, PASS), N("nofield", UNKNOWN, "unread")]))]), record=rec({"n": slot(V_int(1)), "s": unread_slot()})))
    out.append(case("H-any-unknown", pol({"op": "any", "args": [field("n", "eq", V_int(1)), nofield("s", V_int(1))]}), graded(0, "D0", [LV(1, "D1", N("any", UNKNOWN, UNKNOWN, [N("field", FAIL, "mismatch"), N("nofield", UNKNOWN, "unread")]))]), record=rec({"n": slot(V_int(2)), "s": unread_slot()})))
    out.append(case("H-any-pass", pol({"op": "any", "args": [field("n", "eq", V_int(1)), field("n", "eq", V_int(2))]}), graded(1, "D1", [LV(1, "D1", N("any", PASS, PASS, [N("field", FAIL, "mismatch"), N("field", PASS, PASS)]))]), record=rec(n2)))

    out.append(case("H-implies-vacuous", pol({"op": "implies", "if": field("n", "eq", V_int(1)), "then": count("gone[]", 1, 1)}), graded(1, "D1", [LV(1, "D1", N("implies", PASS, PASS, [N("field", FAIL, "mismatch"), N("count", FAIL, FAIL)]))]), record=rec(n2)))
    out.append(case("H-implies-fail", pol({"op": "implies", "if": field("n", "eq", V_int(1)), "then": count("gone[]", 1, 1)}), graded(0, "D0", [LV(1, "D1", N("implies", FAIL, FAIL, [N("field", PASS, PASS), N("count", FAIL, FAIL)]))]), record=rec(n1)))
    out.append(case("H-implies-unknown", pol({"op": "implies", "if": field("n", "eq", V_int(1)), "then": field("m", "eq", V_int(1))}), graded(0, "D0", [LV(1, "D1", N("implies", UNKNOWN, UNKNOWN, [N("field", UNKNOWN, "unread"), N("field", FAIL, "mismatch")]))]), record=rec({"n": unread_slot(), "m": slot(V_int(2))})))

    out.append(case("H-field-missing-not-null", pol(field("n", "eq", V_null())), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))])))
    out.append(case("H-field-null", pol(field("n", "eq", V_null())), graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS))]), record=rec(nnull)))
    out.append(case("H-nofield-missing", pol(nofield("n", V_null())), graded(1, "D1", [LV(1, "D1", N("nofield", PASS, PASS))])))
    out.append(case("H-nofield-null", pol(nofield("n", V_null())), graded(0, "D0", [LV(1, "D1", N("nofield", FAIL, "mismatch"))]), record=rec(nnull)))
    out.append(case("H-nofield-unread", pol(nofield("n", V_int(1))), graded(0, "D0", [LV(1, "D1", N("nofield", UNKNOWN, "unread"))]), record=rec(nunread)))
    out.append(case("H-field-unread", pol(field("n", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", UNKNOWN, "unread"))]), record=rec(nunread)))

    out.append(case("H-type-str", pol(field("n", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "mismatch"))]), record=rec({"n": slot(V_str("1"))})))
    out.append(case("H-type-num", pol(field("n", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "mismatch"))]), record=rec({"n": slot(V_num("1.0"))})))
    out.append(case("H-type-int", pol(field("n", "eq", V_int(1))), graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS))]), record=rec(n1)))
    out.append(case("H-type-bool", pol(field("n", "eq", V_bool(True))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "mismatch"))]), record=rec(n1)))

    out.append(case("H-ne-pass", pol(field("n", "ne", V_null())), graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS))]), record=rec(n1)))
    out.append(case("H-ne-fail", pol(field("n", "ne", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "mismatch"))]), record=rec(n1)))
    out.append(case("H-ne-missing", pol(field("n", "ne", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))])))

    items_same = {"items": slot(V_list([V_int(1), V_int(1)]))}
    items_mix = {"items": slot(V_list([V_int(1), V_int(2)]))}
    items_empty = {"items": slot(V_list([]))}
    items_other = {"items": slot(V_list([V_int(2), V_int(3)]))}
    out.append(case("H-field-all-match", pol(field("items[]", "eq", V_int(1))), graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS))]), record=rec(items_same)))
    out.append(case("H-field-one-mismatch", pol(field("items[]", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "mismatch"))]), record=rec(items_mix)))
    out.append(case("H-field-empty-list", pol(field("items[]", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))]), record=rec(items_empty)))
    out.append(case("H-nofield-list-pass", pol(nofield("items[]", V_int(1))), graded(1, "D1", [LV(1, "D1", N("nofield", PASS, PASS))]), record=rec(items_other)))
    out.append(case("H-nofield-list-fail", pol(nofield("items[]", V_int(1))), graded(0, "D0", [LV(1, "D1", N("nofield", FAIL, "mismatch"))]), record=rec(items_mix)))
    out.append(case("H-each-nonlist", pol(field("items[]", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))]), record=rec({"items": slot(V_int(1))})))
    meta = {"meta": slot(V_map([["k", V_int(1)]])) }
    out.append(case("H-path-map", pol(field("meta.k", "eq", V_int(1))), graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS))]), record=rec(meta)))
    out.append(case("H-path-map-miss", pol(field("meta.z", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))]), record=rec(meta)))
    out.append(case("H-path-each-on-map", pol(field("meta[]", "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))]), record=rec(meta)))

    two = {"items": slot(V_list([V_int(1), V_int(2)]))}
    out.append(case("H-count-hit", pol(count("items[]", 2, 2)), graded(1, "D1", [LV(1, "D1", N("count", PASS, PASS))]), record=rec(two)))
    out.append(case("H-count-miss", pol(count("items[]", 3, 3)), graded(0, "D0", [LV(1, "D1", N("count", FAIL, FAIL))]), record=rec(two)))
    out.append(case("H-count-missing-zero", pol(count("missing[]", 0, 0)), graded(1, "D1", [LV(1, "D1", N("count", PASS, PASS))])))
    out.append(case("H-count-unread", pol(count("n", 0, 5)), graded(0, "D0", [LV(1, "D1", N("count", UNKNOWN, "unread"))]), record=rec(nunread)))

    path8 = "a.b.c.d.e.f.g.h"
    out.append(case("H-path-8", pol(field(path8, "eq", V_int(1))), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))])))
    out.append(case("H-path-9", pol(field("a.b.c.d.e.f.g.h.i", "eq", V_int(1))), fault("bad_path")))
    out.append(case("H-path-empty", pol(field("", "eq", V_int(1))), fault("bad_path")))
    out.append(case("H-path-dot", pol(field("a..b", "eq", V_int(1))), fault("bad_path")))
    out.append(case("H-path-brackets", pol(field("[]", "eq", V_int(1))), fault("bad_path")))
    out.append(case("H-path-bad-each", pol(field("a[b]", "eq", V_int(1))), fault("bad_path")))

    stop = {
        "version": 1,
        "levels": [
            {"id": 0, "name": "D0"},
            {"id": 1, "name": "D1", "require": field("n", "eq", V_int(1))},
            {"id": 2, "name": "D2", "require": field("n", "eq", V_int(2))},
        ],
        "flags": [],
        "consts": {},
    }
    out.append(case("H-stop-at-fail", stop, graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS)), LV(2, "D2", N("field", FAIL, "mismatch"))]), record=rec(n1)))
    unknown_stop = {
        "version": 1,
        "levels": [
            {"id": 0, "name": "D0"},
            {"id": 1, "name": "D1", "require": nofield("n", V_int(1))},
            {"id": 2, "name": "D2", "require": field("n", "eq", V_int(1))},
        ],
        "flags": [],
        "consts": {},
    }
    out.append(case("H-stop-at-unknown", unknown_stop, graded(0, "D0", [LV(1, "D1", N("nofield", UNKNOWN, "unread"))]), record=rec(nunread)))
    climb = pol(field("n", "eq", V_int(1)), extra=[count("items[]", 0, 5)])
    out.append(case("H-climb", climb, graded(2, "D2", [LV(1, "D1", N("field", PASS, PASS)), LV(2, "D2", N("count", PASS, PASS))]), record=rec({"n": slot(V_int(1)), "items": slot(V_list([V_int(1)]))})))

    out.append(case("H-flag-keeps-level", pol(field("n", "eq", V_int(1)), flags=[["mark", upstream()]]), graded(1, "D1", [LV(1, "D1", N("field", PASS, PASS))], [{"name": "mark", "node": N("upstream", FAIL, FAIL)}]), record=rec(n1)))
    stale_pin = [pin("up", "en", hid(4))]
    out.append(case("H-flag-does-not-save", pol(field("n", "eq", V_int(1)), flags=[["stale", upstream()]]), graded(0, "D0", [LV(1, "D1", N("field", FAIL, "absent"))], [{"name": "stale", "node": N("upstream", PASS, "stale")}]), record=rec(pins=stale_pin), upstream_rows=[up("up", "en", hid(5))]))

    out.append(case("H-stale-none", pol(upstream()), graded(0, "D0", [LV(1, "D1", N("upstream", FAIL, FAIL))])))
    out.append(case("H-stale-absent", pol(upstream()), graded(1, "D1", [LV(1, "D1", N("upstream", PASS, "stale"))]), record=rec(pins=stale_pin), upstream_rows=[up("up", "en", "absent")]))
    out.append(case("H-stale-target-unread", pol(upstream()), graded(1, "D1", [LV(1, "D1", N("upstream", PASS, "stale"))]), record=rec(pins=stale_pin), upstream_rows=[up("up", "en", "unreadable")]))
    out.append(case("H-stale-mismatch", pol(upstream()), graded(1, "D1", [LV(1, "D1", N("upstream", PASS, "stale"))]), record=rec(pins=stale_pin), upstream_rows=[up("up", "en", hid(5))]))
    out.append(case("H-stale-match", pol(upstream()), graded(0, "D0", [LV(1, "D1", N("upstream", FAIL, FAIL))]), record=rec(pins=stale_pin), upstream_rows=[up("up", "en", hid(4))]))
    out.append(case("H-stale-list-unread", pol(upstream()), graded(0, "D0", [LV(1, "D1", N("upstream", UNKNOWN, "unread"))]), record=rec(pins_unreadable=True)))
    two_pins = [pin("up", "en", hid(4)), pin("up", "fr", hid(6))]
    out.append(case("H-stale-one-of-two", pol(upstream()), graded(1, "D1", [LV(1, "D1", N("upstream", PASS, "stale"))]), record=rec(pins=two_pins), upstream_rows=[up("up", "en", hid(4)), up("up", "fr", hid(7))]))

    per = {"op": "perref", "ns": "source", "kind": "source_check", "result": V_str("ok"), "eq": [], "spec_eq": None, "family_not_writer": False, "not_in_batch_with": None}
    out.append(case("H-perref-zero", pol(per), graded(1, "D1", [LV(1, "D1", N("perref", PASS, PASS))])))
    out.append(case("H-perref-absent", pol(per), graded(0, "D0", [LV(1, "D1", N("perref", FAIL, "absent"))]), record=rec(refs={"source": ["k"]})))
    out.append(case("H-perref-refs-unread", pol(per), graded(0, "D0", [LV(1, "D1", N("perref", UNKNOWN, "unread"))]), record=rec(refs_unreadable=["source"])))
    latest_bad = [
        cl(1, "source_check", 10, key("source", "k"), [["result", V_str("ok")]]),
        cl(255, "source_check", 20, key("source", "k"), [["result", V_str("bad")]]),
        cl(2, "source_check", 20, key("source", "k"), [["result", V_str("ok")]]),
    ]
    out.append(case("H-perref-latest-not-filter", pol(per), graded(0, "D0", [LV(1, "D1", N("perref", FAIL, "mismatch", claims=[hid(255)]))]), record=rec(refs={"source": ["k"]}), claims=latest_bad))
    latest_ok = [
        cl(2, "source_check", 10, key("source", "k"), [["result", V_str("bad")]]),
        cl(1, "source_check", 30, key("source", "k"), [["result", V_str("ok")]]),
    ]
    out.append(case("H-perref-latest-ok", pol(per), graded(1, "D1", [LV(1, "D1", N("perref", PASS, PASS, claims=[hid(1)]))]), record=rec(refs={"source": ["k"]}), claims=latest_ok))
    batched = dict(per)
    batched["not_in_batch_with"] = "audit_batch_invalid"
    per_claims = [
        cl(10, "source_check", 20, key("source", "k"), [["result", V_str("ok")]], batches=[hid(9)]),
        cl(8, "source_check", 10, key("source", "k"), [["result", V_str("bad")]]),
        cl(11, "audit_batch_invalid", 6, sub_batch(9)),
    ]
    out.append(case("H-perref-batch-keeps-older", pol(batched), graded(0, "D0", [LV(1, "D1", N("perref", FAIL, "mismatch", claims=[hid(8)]))]), record=rec(refs={"source": ["k"]}), claims=per_claims))

    audit = cl(3, "audit", 5, ver(), [["result", V_str("pass")]], batches=[hid(9)])
    inv = cl(4, "audit_batch_invalid", 6, sub_batch(9))
    cond_batch = claim_cond(not_in_batch_with="audit_batch_invalid")
    out.append(case("H-batch-clear", pol(cond_batch), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(3)]))]), claims=[audit]))
    out.append(case("H-batch-hit", pol(cond_batch), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[audit, inv]))
    inv_off = cl(4, "audit_batch_invalid", 6, sub_batch(9), counts=False)
    out.append(case("H-batch-uncounted", pol(cond_batch), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(3)]))]), claims=[audit, inv_off]))
    inv_other = cl(4, "audit_batch_invalid", 6, sub_batch(8))
    out.append(case("H-batch-other", pol(cond_batch), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(3)]))]), claims=[audit, inv_other]))
    inv_unread = cl(5, "audit_batch_invalid", 6, sub_batch(9), readable=False)
    out.append(case("H-batch-unread", pol(cond_batch), graded(0, "D0", [LV(1, "D1", N("claim", UNKNOWN, "unknown", claims=[hid(3)]))]), claims=[audit, inv_unread]))
    inv_kindless = cl(6, None, 6, sub_batch(9), readable=False)
    out.append(case("H-batch-kindless", pol(cond_batch), graded(0, "D0", [LV(1, "D1", N("claim", UNKNOWN, "unknown", claims=[hid(3)]))]), claims=[audit, inv_kindless]))
    out.append(case("H-batch-unread-fail", pol(cond_batch), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[inv_unread]))
    hidden_newer = cl(4, "source_check", 50, key("source", "k"), readable=False)
    hidden_kind = cl(5, None, 50, key("source", "k"), readable=False)
    out.append(case("H-perref-hidden-newer", pol(per), graded(0, "D0", [LV(1, "D1", N("perref", UNKNOWN, "unknown", claims=[hid(1)]))]), record=rec(refs={"source": ["k"]}), claims=latest_ok + [hidden_newer]))
    out.append(case("H-perref-hidden-kindless", pol(per), graded(0, "D0", [LV(1, "D1", N("perref", UNKNOWN, "unknown", claims=[hid(1)]))]), record=rec(refs={"source": ["k"]}), claims=latest_ok + [hidden_kind]))
    out.append(case("H-perref-hidden-mismatch", pol(per), graded(0, "D0", [LV(1, "D1", N("perref", FAIL, "mismatch", claims=[hid(255)]))]), record=rec(refs={"source": ["k"]}), claims=latest_bad + [hidden_newer]))

    out.append(case("H-notclaim-absent", pol({"op": "notclaim", "kind": "audit"}), graded(1, "D1", [LV(1, "D1", N("notclaim", PASS, PASS))])))
    out.append(case("H-notclaim-hit", pol({"op": "notclaim", "kind": "audit"}), graded(0, "D0", [LV(1, "D1", N("notclaim", FAIL, FAIL, claims=[hid(3)]))]), claims=[audit]))
    other_row = cl(3, "audit", 5, ver(table="u"), [["result", V_str("pass")]])
    out.append(case("H-notclaim-other-record", pol({"op": "notclaim", "kind": "audit"}), graded(1, "D1", [LV(1, "D1", N("notclaim", PASS, PASS))]), claims=[other_row]))
    out.append(case("H-notclaim-list-unread", pol({"op": "notclaim", "kind": "audit"}), graded(0, "D0", [LV(1, "D1", N("notclaim", UNKNOWN, "unread"))]), claims_unreadable=True))
    poison = cl(6, None, 1, ver(), readable=False)
    out.append(case("H-notclaim-poison", pol({"op": "notclaim", "kind": "audit"}), graded(0, "D0", [LV(1, "D1", N("notclaim", UNKNOWN, "unread"))]), claims=[poison]))
    out.append(case("H-notclaim-witness", pol({"op": "notclaim", "kind": "audit"}), graded(0, "D0", [LV(1, "D1", N("notclaim", FAIL, FAIL, claims=[hid(3)]))]), claims=[audit, poison]))

    same = claim_cond(family_not_writer=True)
    by_ann = cl(3, "audit", 5, ver(), [["result", V_str("pass")]], actor="ann")
    by_bob = cl(3, "audit", 5, ver(), [["result", V_str("pass")]], actor="bob")
    out.append(case("H-family-same", pol(same), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[by_ann], writers=fam(["acme"]), actors=ACTORS))
    out.append(case("H-family-other", pol(same), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(3)]))]), claims=[by_bob], writers=fam(["acme"]), actors=ACTORS))
    out.append(case("H-family-superset", pol(same), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[by_bob], writers=fam(["acme", "beta"]), actors=ACTORS))
    out.append(case("H-family-unknown", pol(same), graded(0, "D0", [LV(1, "D1", N("claim", UNKNOWN, "unknown"))]), claims=[by_bob], writers={"status": "unknown"}, actors=ACTORS))
    out.append(case("H-family-unknown-empty", pol(same), graded(0, "D0", [LV(1, "D1", N("claim", UNKNOWN, "unknown"))]), writers={"status": "unknown"}, actors=ACTORS))

    both_same = [
        cl(1, "audit", 5, ver(), [["result", V_str("pass")]], actor="ann"),
        cl(2, "audit", 6, ver(), [["result", V_str("pass")]], actor="bob"),
    ]
    distinct = claim_cond(count_ge=2, distinct_families=2)
    out.append(case("H-distinct-short", pol(distinct), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, FAIL, claims=[hid(1), hid(2)]))]), claims=both_same, actors={"ann": ACTORS["ann"], "bob": {"family": "acme", "role": "reviewer"}}))
    out.append(case("H-distinct-ok", pol(distinct), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(1), hid(2)]))]), claims=both_same, actors=ACTORS))

    consts = {"checker_spec": "aa"}
    spec_cond = claim_cond(spec_eq="checker_spec")
    out.append(case("H-spec-match", pol(spec_cond, consts=consts), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(3)]))]), claims=[cl(3, "audit", 5, ver(), [["result", V_str("pass")]], spec="aa")]))
    out.append(case("H-spec-differ", pol(spec_cond, consts=consts), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[cl(3, "audit", 5, ver(), [["result", V_str("pass")]], spec="bb")]))
    out.append(case("H-spec-missing", pol(spec_cond, consts=consts), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[cl(3, "audit", 5, ver(), [["result", V_str("pass")]])]))
    out.append(case("H-spec-const-missing", pol(claim_cond(spec_eq="missing")), fault("param")))

    out.append(case("H-bound-content", pol(claim_cond()), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[cl(3, "audit", 5, ver(hid(2)), [["result", V_str("pass")]])]))
    out.append(case("H-bound-any", pol(claim_cond(bound="any")), graded(1, "D1", [LV(1, "D1", N("claim", PASS, PASS, claims=[hid(3)]))]), claims=[cl(3, "audit", 5, ver(hid(2)), [["result", V_str("pass")]])]))
    out.append(case("H-body-mismatch", pol(claim_cond()), graded(0, "D0", [LV(1, "D1", N("claim", FAIL, "absent"))]), claims=[cl(3, "audit", 5, ver(), [["result", V_str("fail")]])]))
    out.append(case("H-claims-unread", pol(claim_cond()), graded(0, "D0", [LV(1, "D1", N("claim", UNKNOWN, "unread"))]), claims_unreadable=True))

    opened = cl(4, "finding", 8, ver(hid(2)), [["severity", V_str("blocker")]])
    closer = cl(5, "finding_close", 9, sub_claim(4), actor="ann")
    wrong = cl(5, "finding_close", 9, sub_claim(4), actor="bob")
    minor = cl(4, "finding", 8, ver(), [["severity", V_str("minor")]])
    noopen = {"op": "noopen", "open": "finding", "close": "finding_close", "close_roles": ["reviewer"], "severity_in": [V_str("blocker"), V_str("major")]}
    out.append(case("H-open-unclosed", pol(noopen), graded(0, "D0", [LV(1, "D1", N("noopen", FAIL, FAIL, claims=[hid(4)]))]), claims=[opened], actors=ACTORS))
    out.append(case("H-open-closed", pol(noopen), graded(1, "D1", [LV(1, "D1", N("noopen", PASS, PASS, claims=[hid(4), hid(5)]))]), claims=[opened, closer], actors=ACTORS))
    out.append(case("H-open-wrong-role", pol(noopen), graded(0, "D0", [LV(1, "D1", N("noopen", FAIL, FAIL, claims=[hid(4)]))]), claims=[opened, wrong], actors=ACTORS))
    out.append(case("H-open-other-severity", pol(noopen), graded(1, "D1", [LV(1, "D1", N("noopen", PASS, PASS))]), claims=[minor], actors=ACTORS))
    out.append(case("H-open-list-unread", pol(noopen), graded(0, "D0", [LV(1, "D1", N("noopen", UNKNOWN, "unread"))]), claims_unreadable=True))
    out.append(case("H-open-poison", pol(noopen), graded(0, "D0", [LV(1, "D1", N("noopen", UNKNOWN, "unread"))]), claims=[poison], actors=ACTORS))
    out.append(case("H-open-witness", pol(noopen), graded(0, "D0", [LV(1, "D1", N("noopen", FAIL, FAIL, claims=[hid(4)]))]), claims=[opened, poison], actors=ACTORS))
    empty_sev = dict(noopen)
    empty_sev["severity_in"] = []
    out.append(case("H-open-empty-severity", pol(empty_sev), graded(1, "D1", [LV(1, "D1", N("noopen", PASS, PASS))]), claims=[opened], actors=ACTORS))

    out.append(case("H-version", {"version": 2, "levels": [{"id": 0, "name": "D0"}], "flags": [], "consts": {}}, fault("version")))
    out.append(case("H-levels-empty", {"version": 1, "levels": [], "flags": [], "consts": {}}, fault("levels")))
    out.append(case("H-levels-gap", {"version": 1, "levels": [{"id": 0, "name": "D0"}, {"id": 2, "name": "D2", "require": field("n", "eq", V_int(1))}], "flags": [], "consts": {}}, fault("levels")))
    out.append(case("H-level0-require", {"version": 1, "levels": [{"id": 0, "name": "D0", "require": field("n", "eq", V_int(1))}], "flags": [], "consts": {}}, fault("levels")))
    wide = [{"id": 0, "name": "D0"}]
    for i in range(1, 17):
        wide.append({"id": i, "name": f"D{i}", "require": {"op": "all", "args": []}})
    out.append(case("H-levels-17", {"version": 1, "levels": wide, "flags": [], "consts": {}}, fault("levels")))
    out.append(case("H-unknown-op", pol({"op": "xor"}), fault("unknown_kind")))
    out.append(case("H-ge-le", pol(count("n", 2, 1)), fault("param")))
    dup_eq = claim_cond(eq=[["result", V_str("pass")], ["result", V_str("fail")]])
    out.append(case("H-dup-eq", pol(dup_eq), fault("param")))
    out.append(case("H-dup-flag", pol(upstream(), flags=[["a", upstream()], ["a", upstream()]]), fault("param")))
    del sunread
    return out


def ints(n):
    return V_list([V_int(1)] * n)


def filler(n, kind="other"):
    rows = []
    change = hid(1)
    for i in range(n):
        rows.append(
            {
                "id": hid(i + 1),
                "kind": kind,
                "actor": "ann",
                "valid_ms": 1,
                "subject": {"type": "change", "id": change},
                "body": [],
                "spec": None,
                "counts": True,
                "readable": True,
                "batches": [],
            }
        )
    return rows


def nested_not(inner, wraps):
    cond = inner
    for _ in range(wraps):
        cond = {"op": "not", "arg": cond}
    return cond


def check_shape(got, shape):
    if got["outcome"] != shape["outcome"]:
        raise AssertionError((got["outcome"], shape))
    if shape["outcome"] != "graded":
        if got.get("fault") != shape.get("fault"):
            raise AssertionError((got, shape))
        return
    if got["level"] != shape["level"]:
        raise AssertionError((got["level"], shape["level"], got))
    truths = [level["node"]["truth"] for level in got["levels"]]
    if truths != shape["truths"]:
        raise AssertionError((truths, shape["truths"]))
    if "codes" in shape:
        codes = [level["node"]["code"] for level in got["levels"]]
        if codes != shape["codes"]:
            raise AssertionError((codes, shape["codes"]))
    if "children" in shape:
        kids = [child["truth"] for child in got["levels"][0]["node"]["children"]]
        if kids != shape["children"]:
            raise AssertionError((kids, shape["children"]))
    if "flags" in shape:
        flags = [flag["node"]["truth"] for flag in got["flags"]]
        if flags != shape["flags"]:
            raise AssertionError((flags, shape["flags"]))


def cap_specs():
    specs = []
    specs.append(("H-count-4096", pol(count("items[]", 4096, 4096)), rec({"items": slot(ints(4096))}), [], {"outcome": "graded", "level": 1, "truths": [PASS], "codes": [PASS]}))
    specs.append(("H-count-4097", pol(count("items[]", 0, 0)), rec({"items": slot(ints(4097))}), [], {"outcome": "graded", "level": 0, "truths": [LIMIT], "codes": ["limit"]}))
    specs.append(("H-not-limit", pol({"op": "not", "arg": count("items[]", 0, 0)}), rec({"items": slot(ints(4097))}), [], {"outcome": "graded", "level": 0, "truths": [LIMIT], "codes": ["limit"], "children": [LIMIT]}))
    fail_and_limit = {"op": "all", "args": [field("n", "eq", V_int(1)), count("items[]", 0, 0)]}
    specs.append(("H-all-fail-absorbs-limit", pol(fail_and_limit), rec({"n": slot(V_int(2)), "items": slot(ints(4097))}), [], {"outcome": "graded", "level": 0, "truths": [FAIL], "codes": [FAIL], "children": [FAIL, LIMIT]}))
    pass_or_limit = {"op": "any", "args": [field("n", "eq", V_int(1)), count("items[]", 0, 0)]}
    specs.append(("H-any-pass-absorbs-limit", pol(pass_or_limit), rec({"n": slot(V_int(1)), "items": slot(ints(4097))}), [], {"outcome": "graded", "level": 1, "truths": [PASS], "codes": [PASS], "children": [PASS, LIMIT]}))
    unknown_and_limit = {"op": "all", "args": [field("n", "eq", V_int(1)), count("items[]", 0, 0)]}
    specs.append(("H-all-limit-over-unknown", pol(unknown_and_limit), rec({"n": unread_slot(), "items": slot(ints(4097))}), [], {"outcome": "graded", "level": 0, "truths": [LIMIT], "codes": ["limit"], "children": [UNKNOWN, LIMIT]}))
    unknown_or_limit = {"op": "any", "args": [field("n", "eq", V_int(1)), count("items[]", 0, 0)]}
    specs.append(("H-any-limit-over-unknown", pol(unknown_or_limit), rec({"n": unread_slot(), "items": slot(ints(4097))}), [], {"outcome": "graded", "level": 0, "truths": [LIMIT], "codes": ["limit"], "children": [UNKNOWN, LIMIT]}))
    implies_limit = {"op": "implies", "if": count("items[]", 0, 0), "then": field("n", "eq", V_int(1))}
    specs.append(("H-implies-limit", pol(implies_limit), rec({"n": slot(V_int(2)), "items": slot(ints(4097))}), [], {"outcome": "graded", "level": 0, "truths": [LIMIT], "codes": ["limit"], "children": [LIMIT, FAIL]}))

    per = {"op": "perref", "ns": "source", "kind": "source_check", "result": V_str("ok"), "eq": [], "spec_eq": None, "family_not_writer": False, "not_in_batch_with": None}
    ladder = pol(per, flags=[["mark", claim_cond(count_ge=0, eq=[])]], extra=[{"op": "notclaim", "kind": "audit"}])
    specs.append(("H-scan-4096", pol({"op": "notclaim", "kind": "audit"}), rec(), filler(4096), {"outcome": "graded", "level": 1, "truths": [PASS], "codes": [PASS]}))
    specs.append(("H-scan-4097", ladder, rec(), filler(4097), {"outcome": "graded", "level": 1, "truths": [PASS, LIMIT], "codes": [PASS, "limit"], "flags": [LIMIT]}))

    deep_ok = pol(nested_not(field("n", "eq", V_int(1)), 15))
    specs.append(("H-depth-16", deep_ok, rec(), [], {"outcome": "graded", "level": 1, "truths": [PASS]}))
    deep_bad = pol(nested_not(field("n", "eq", V_int(1)), 16))
    specs.append(("H-depth-17", deep_bad, rec(), [], {"outcome": "policy_fault", "fault": "depth"}))

    child = field("n", "eq", V_int(1))
    specs.append(("H-nodes-256", pol({"op": "all", "args": [child] * 255}), rec({"n": slot(V_int(1))}), [], {"outcome": "graded", "level": 1, "truths": [PASS]}))
    specs.append(("H-nodes-257", pol({"op": "all", "args": [child] * 256}), rec({"n": slot(V_int(1))}), [], {"outcome": "policy_fault", "fault": "nodes"}))
    return specs


def realized_caps():
    cases = []
    for cid, policy, record, claims, shape in cap_specs():
        item = case(cid, policy, None, record=record, claims=claims)
        got = grade_case(item)
        check_shape(got, shape)
        item["expect"] = got
        cases.append(item)
    return cases


PATHS = ["n", "items[]", "meta.k", "missing[]"]
LEAF_VALUES = [V_null(), V_int(1), V_str("ok"), V_bool(True)]


def rand_leaf(rng):
    kind = rng.randrange(8)
    if kind == 0:
        return field(rng.choice(PATHS), rng.choice(["eq", "ne"]), rng.choice(LEAF_VALUES))
    if kind == 1:
        return nofield(rng.choice(PATHS), rng.choice(LEAF_VALUES))
    if kind == 2:
        ge = rng.randrange(3)
        return count(rng.choice(PATHS), ge, ge + rng.randrange(3))
    if kind == 3:
        return claim_cond(
            kind=rng.choice(["audit", "check"]),
            bound=rng.choice(["content", "any"]),
            family_not_writer=bool(rng.randrange(2)),
            count_ge=rng.choice([0, 1, 2]),
            distinct_families=rng.choice([None, 1, 2]),
            not_in_batch_with=rng.choice([None, "audit_batch_invalid"]),
            spec_eq=rng.choice([None, "spec"]),
            eq=[["result", rng.choice([V_str("pass"), V_str("ok")])]],
        )
    if kind == 4:
        return {
            "op": "perref",
            "ns": "source",
            "kind": "source_check",
            "result": rng.choice(LEAF_VALUES),
            "eq": [],
            "spec_eq": None,
            "family_not_writer": bool(rng.randrange(2)),
            "not_in_batch_with": None,
        }
    if kind == 5:
        return {"op": "notclaim", "kind": rng.choice(["audit", "note"])}
    if kind == 6:
        return {
            "op": "noopen",
            "open": "finding",
            "close": "finding_close",
            "close_roles": ["reviewer"],
            "severity_in": [V_str("blocker")],
        }
    return upstream()


def rand_cond(rng, depth):
    if depth >= 2 or rng.randrange(3) == 0:
        return rand_leaf(rng)
    op = rng.choice(["all", "any", "and", "or", "not", "implies"])
    if op == "not":
        return {"op": "not", "arg": rand_cond(rng, depth + 1)}
    if op == "implies":
        return {"op": "implies", "if": rand_cond(rng, depth + 1), "then": rand_cond(rng, depth + 1)}
    return {"op": op, "args": [rand_cond(rng, depth + 1) for _ in range(rng.randrange(3))]}


def rand_claim(rng, i):
    kind = rng.choice(["audit", "check", "source_check", "finding", "finding_close", "audit_batch_invalid", "note"])
    pick = rng.randrange(4)
    if pick == 0:
        subject = ver(hid(1) if rng.randrange(2) == 0 else hid(2))
    elif pick == 1:
        subject = key("source", rng.choice(["k", "m"]))
    elif pick == 2:
        subject = sub_claim(rng.randrange(1, 5))
    else:
        subject = sub_batch(9)
    body = []
    if rng.randrange(2) == 0:
        body.append(["result", rng.choice([V_str("pass"), V_str("ok"), V_str("bad")])])
    if kind == "finding":
        body.append(["severity", V_str(rng.choice(["blocker", "minor"]))])
    return cl(
        1000 + i,
        kind,
        rng.randrange(1, 40),
        subject,
        body,
        actor=rng.choice(["ann", "bob", "cy"]),
        counts=bool(rng.randrange(2)),
        readable=rng.randrange(3) != 0,
        batches=[hid(9)] if rng.randrange(2) == 0 else [],
        spec="ab" if rng.randrange(2) == 0 else None,
    )


def rand_record(rng):
    fields = {}
    roll = rng.randrange(5)
    if roll == 1:
        fields["n"] = unread_slot()
    elif roll == 2:
        fields["n"] = slot(V_null())
    elif roll == 3:
        fields["n"] = slot(V_int(rng.choice([0, 1, 2])))
    elif roll == 4:
        fields["n"] = slot(V_str(rng.choice(["1", "ok"])))
    items = [V_int(rng.choice([1, 2])) for _ in range(rng.randrange(4))]
    fields["items"] = slot(V_list(items))
    fields["meta"] = slot(V_map([["k", V_int(1)]]))
    refs = {}
    ref_roll = rng.randrange(3)
    if ref_roll == 1:
        refs["source"] = ["k"]
    elif ref_roll == 2:
        refs["source"] = ["k", "m"]
    pins = []
    if rng.randrange(2) == 0:
        pins.append(pin("up", "en", hid(rng.randrange(1, 5))))
    return rec(
        fields,
        refs=refs,
        pins=pins,
        refs_unreadable=["source"] if rng.randrange(8) == 0 else [],
        pins_unreadable=rng.randrange(10) == 0,
    )


def rand_writers(rng):
    roll = rng.randrange(5)
    if roll == 0:
        return {"status": "unknown"}
    if roll == 1:
        return {"status": "unreadable"}
    if roll == 2:
        return fam(["acme"])
    if roll == 3:
        return fam(["acme", "beta"])
    return fam([])


def random_cases(n):
    rng = random.Random(SEED)
    cases = []
    for i in range(n):
        record = rand_record(rng)
        claims = []
        unread = rng.randrange(12) == 0
        if not unread:
            claims = [rand_claim(rng, j) for j in range(rng.randrange(5))]
        upstream_rows = []
        for item in record["pins"]:
            upstream_rows.append(up(item["table"], item["id"], rng.choice(["absent", "unreadable", item["hash"], hid(9)])))
        levels_n = rng.choice([1, 2])
        reqs = [rand_cond(rng, 0) for _ in range(levels_n)]
        flags = []
        if rng.randrange(2) == 0:
            flags.append(["mark", rand_cond(rng, 1)])
        policy = pol(reqs[0], flags=flags, consts={"spec": "ab"}, extra=reqs[1:])
        item = case(
            f"R{i:04d}",
            policy,
            None,
            record=record,
            claims=claims,
            claims_unreadable=unread,
            writers=rand_writers(rng),
            actors=ACTORS,
            upstream_rows=upstream_rows,
        )
        problem = validate(policy)
        if problem:
            raise AssertionError((item["id"], problem))
        item["expect"] = grade_case(item)
        cases.append(item)
    return cases


def build_corpus():
    cases = []
    cases.extend(literal_cases())
    cases.extend(realized_caps())
    cases.extend(random_cases(260))
    ids = [item["id"] for item in cases]
    if len(ids) != len(set(ids)):
        raise AssertionError("duplicate case id")
    if len(cases) < 300:
        raise AssertionError(len(cases))
    return {"seed": SEED, "count": len(cases), "cases": cases}


class RulesRefTest(unittest.TestCase):
    def test_kleene(self):
        self.assertEqual(negate(PASS), FAIL)
        self.assertEqual(negate(FAIL), PASS)
        self.assertEqual(negate(UNKNOWN), UNKNOWN)
        self.assertEqual(negate(LIMIT), LIMIT)
        self.assertEqual(all_truth([]), PASS)
        self.assertEqual(any_truth([]), FAIL)
        self.assertEqual(all_truth([PASS, PASS]), PASS)
        self.assertEqual(all_truth([PASS, FAIL]), FAIL)
        self.assertEqual(all_truth([FAIL, UNKNOWN]), FAIL)
        self.assertEqual(all_truth([FAIL, LIMIT]), FAIL)
        self.assertEqual(all_truth([PASS, UNKNOWN]), UNKNOWN)
        self.assertEqual(all_truth([PASS, LIMIT]), LIMIT)
        self.assertEqual(all_truth([UNKNOWN, LIMIT]), LIMIT)
        self.assertEqual(any_truth([FAIL, FAIL]), FAIL)
        self.assertEqual(any_truth([FAIL, PASS]), PASS)
        self.assertEqual(any_truth([PASS, LIMIT]), PASS)
        self.assertEqual(any_truth([FAIL, LIMIT]), LIMIT)
        self.assertEqual(any_truth([FAIL, UNKNOWN]), UNKNOWN)
        self.assertEqual(any_truth([UNKNOWN, LIMIT]), LIMIT)
        truth = FAIL
        for _ in range(15):
            truth = negate(truth)
        self.assertEqual(truth, PASS)

    def test_literals(self):
        for item in literal_cases():
            got = grade_case(item)
            self.assertEqual(got, item["expect"], item["id"])

    def test_caps_and_corpus(self):
        first = build_corpus()
        second = build_corpus()
        self.assertEqual(first, second)
        self.assertGreaterEqual(first["count"], 300)
        self.assertEqual(first["seed"], SEED)
        for item in first["cases"]:
            again = grade_case(item)
            self.assertEqual(again, item["expect"], item["id"])


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    dest = os.path.join(here, "rules_cases.json")
    corpus = build_corpus()
    with open(dest, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(corpus, handle, ensure_ascii=True, separators=(",", ":"))
        handle.write("\n")
    print(f"wrote {corpus['count']} {dest}")
    unittest.main()
