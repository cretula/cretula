# -*- coding: utf-8 -*-
"""j1_ref.py -- Independent reference for replay event scoring and pending ledger entries.

Implements the gate wire formats without reading j1_events.rs or j1_pending.rs:

- Gate usage blob 0x06, A14 window blob 0x07, and gate keys
- Pending entry id and framing: kind, first_ms, LEB-prefixed parts, and trailing
  origin_ms only when reopened
- Pending object hashing using domain strings from names.py

A14: drop leaves with event_ms <= t - 24h, sum scores for the nominal actor,
then write the current step. Stored leaf scores stay frozen in fifths; the
step's nominal session header counts as one D0 insert (+1 fifth).

A15: baseline is a verified snapshot whose db_root lies on an earlier
first-parent step. Current-step or second-parent seals emit seal-unbound
without blocking publish; missing baseline disables A15 only, whereas
unreadable inputs emit missing-input and block publish. Thresholds use strict
inequality (group >= 20, >3% low, >10% high).

Pending kinds 16..21 follow the fixed part order. Detail payloads for kinds
17/18/20 (excluded from id) encode severity byte, CE(reason instances), and
CE(impact four-tuple: insert, modify, delete, loss). Closing an entry does not
decrement grant usage counters.

Usage: python3 j1_ref.py --emit
"""

from __future__ import annotations

import json
import re
import sys

import cretula_ref as V
import e8_ref as E
import names

DOM_PENDING = names.domain("pending")
OBJ_BLOB = 6
WINDOW_MS = 86_400_000
HOUR_MS = 3_600_000
A14_HIGH = 10_000
A1_DELETE, A1_MODIFY, A1_INSERT = 15, 5, 1
LEVEL_WEIGHT = (1, 2, 4, 8, 16)
HEADER_FIFTHS = 1
GROUP_MIN = 20
A15_LOW_PCT = 3
A15_HIGH_PCT = 10
U64_MAX = (1 << 64) - 1
OPEN_TAG = 0x02
CLOSED_TAG = 0x03
DEMO_T = 1_700_000_000_000
MAX_ACTOR = 1024 - 1 - 8 - 1 - 32

DIMS = ("insert", "modify", "delete", "level", "loss")
DIM_BYTES = tuple(name.encode("ascii") for name in DIMS)
VOID_NAME = {1: "claim", 2: "grant", 3: "adopt", 4: "revert", 5: "seal"}
_RULE_RE = re.compile(r"^a[0-9]+$")
_UNIT = {"delete": A1_DELETE, "modify": A1_MODIFY, "insert": A1_INSERT}


class J1Error(ValueError):
    def __init__(self, kind, message):
        self.kind = kind
        super().__init__(message)


def _bad(message):
    raise J1Error("invalid", message)


def _corrupt(message):
    raise J1Error("corrupt", message)


def _limit(message):
    raise J1Error("limit", message)


def _u64(n, what):
    if type(n) is not int or n < 0 or n > U64_MAX:
        _bad(what)
    return n


def _i64_time(n, what):
    if type(n) is not int or n < 1 or n > V.I64_MAX:
        _bad(what)
    return n


def _i64be(n):
    return _i64_time(n, "time").to_bytes(8, "big")


def _b32(data, what="hash"):
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        _bad(what)
    return bytes(data)


def _actor(name):
    if not isinstance(name, str) or "\x00" in name:
        _bad("actor")
    raw = name.encode("utf-8")
    if not 1 <= len(raw) <= MAX_ACTOR:
        _bad("actor")
    return name


def _rule_bytes(text):
    if not isinstance(text, str) or "\x00" in text or text == "":
        _bad("rule")
    if _RULE_RE.fullmatch(text) is not None:
        _bad("rule")
    raw = text.encode("utf-8")
    if len(raw) > 128:
        _bad("rule")
    return raw


def _add(total, extra):
    if extra < 0 or total > U64_MAX - extra:
        _limit("a1")
    return total + extra


def _sat(total, extra):
    _u64(total, "usage")
    _u64(extra, "usage")
    if total > U64_MAX - extra:
        return U64_MAX
    return total + extra


def fifths_text(n):
    """一點小數：每一分是 0.2。5501 → 1100.2。整數運算，不用浮點。"""
    _u64(n, "fifths")
    whole, frac = divmod(n, 5)
    return "%d.%d" % (whole, frac * 2)


def a1_fifths(rows):
    """列是 (op, level, count)。名義標頭固定再加 HEADER_FIFTHS（D0 新增）。"""
    total = 0
    for op, level, count in rows:
        if op not in _UNIT:
            _bad("op")
        if type(level) is not int or not 0 <= level <= 4:
            _bad("level")
        if type(count) is not int or count < 0:
            _bad("count")
        unit = _UNIT[op]
        weight = LEVEL_WEIGHT[level]
        if count > U64_MAX // unit:
            _limit("a1")
        prod = count * unit
        if prod > U64_MAX // weight:
            _limit("a1")
        total = _add(total, prod * weight)
    total = _add(total, HEADER_FIFTHS)
    return total


def window_key(event_ms, actor, change):
    _i64_time(event_ms, "event_ms")
    _actor(actor)
    digest = _b32(change, "change")
    return bytes([0x05]) + event_ms.to_bytes(8, "big") + actor.encode("utf-8") + b"\x00" + digest


def window_blob(score):
    _u64(score, "score")
    return bytes([0x07, 0x01]) + score.to_bytes(8, "big")


def blob_hash(blob):
    return V.sha256(names.DOM_OBJECT + bytes([OBJ_BLOB]) + blob)


def apply_window(events, t, actor, rows, change):
    """先修剪，再判定，再附上本步。回傳的 events 含本步。"""
    t = _i64_time(t, "t")
    actor = _actor(actor)
    score = a1_fifths(rows)
    _b32(change, "change")
    cutoff = t - WINDOW_MS
    kept = []
    seen = set()
    for item in events:
        event_ms, ev_actor, ev_change, ev_score = item
        _i64_time(event_ms, "event_ms")
        _actor(ev_actor)
        _b32(ev_change, "change")
        _u64(ev_score, "score")
        if event_ms >= t:
            _bad("history at or after t")
        if event_ms <= cutoff:
            continue
        if event_ms in seen:
            _bad("same millisecond")
        seen.add(event_ms)
        kept.append((event_ms, ev_actor, bytes(ev_change), ev_score))
    total = score
    for _event_ms, ev_actor, _ev_change, ev_score in kept:
        if ev_actor == actor:
            total = _add(total, ev_score)
    kept.append((t, actor, bytes(change), score))
    kept.sort(key=lambda row: window_key(row[0], row[1], row[2]))
    severity = "high" if total > A14_HIGH else None
    return {
        "cutoff": cutoff,
        "events": tuple(kept),
        "own": score,
        "total": total,
        "severity": severity,
    }


class Usage(object):
    def __init__(self, insert, modify, delete, level, loss):
        self.insert = _u64(insert, "usage")
        self.modify = _u64(modify, "usage")
        self.delete = _u64(delete, "usage")
        if type(level) is not int or not 0 <= level <= 255:
            _bad("level")
        self.level = level
        self.loss = _u64(loss, "usage")

    def encode(self):
        out = bytearray((0x06, 0x01))
        for n in (self.insert, self.modify, self.delete):
            out += n.to_bytes(8, "big")
        out.append(self.level)
        out += self.loss.to_bytes(8, "big")
        return bytes(out)


def decode_usage(blob):
    if len(blob) != 35 or blob[0] != 0x06 or blob[1] != 0x01:
        _corrupt("usage")
    nums = [int.from_bytes(blob[i:i + 8], "big") for i in (2, 10, 18)]
    level = blob[26]
    loss = int.from_bytes(blob[27:35], "big")
    got = Usage(nums[0], nums[1], nums[2], level, loss)
    if got.encode() != blob:
        _corrupt("usage")
    return got


def merge_usage(old, insert, modify, delete, level, loss):
    """五個欄位只增。計數加到 2^64-1 停住。level 取較高的。"""
    fresh = Usage(insert, modify, delete, level, loss)
    if old is None:
        return fresh
    if not isinstance(old, Usage):
        _bad("usage")
    return Usage(
        _sat(old.insert, fresh.insert),
        _sat(old.modify, fresh.modify),
        _sat(old.delete, fresh.delete),
        max(old.level, fresh.level),
        _sat(old.loss, fresh.loss),
    )


def _usage_fell(old, new):
    return (
        new.insert < old.insert
        or new.modify < old.modify
        or new.delete < old.delete
        or new.level < old.level
        or new.loss < old.loss
    )


def replace_usage(old, new):
    if not isinstance(new, Usage):
        _bad("usage")
    if old is not None and _usage_fell(old, new):
        raise J1Error("invalid", "usage fell")
    return new


def grant_key(grant_id):
    return bytes([0x04]) + _b32(grant_id, "grant")


def encode_parts(parts):
    out = bytearray(V.leb128(len(parts)))
    for part in parts:
        if not isinstance(part, (bytes, bytearray)):
            _bad("part")
        raw = bytes(part)
        out += V.leb128(len(raw))
        out += raw
    return bytes(out)


def _leb(buf, pos):
    try:
        return V.read_leb128(buf, pos)
    except V.CretulaError as exc:
        _corrupt(str(exc))


def decode_parts(buf, pos):
    count, pos = _leb(buf, pos)
    if count > 8:
        _corrupt("parts")
    parts = []
    for _ in range(count):
        length, pos = _leb(buf, pos)
        if length > 4096 or pos + length > len(buf):
            _corrupt("part")
        parts.append(buf[pos:pos + length])
        pos += length
    return tuple(parts), pos


def pending_id(kind, first_ms, origin_ms, parts):
    if type(kind) is not int or not 16 <= kind <= 21:
        _bad("kind")
    _i64_time(first_ms, "first_ms")
    _i64_time(origin_ms, "origin_ms")
    if origin_ms > first_ms:
        _bad("origin")
    obj = encode_parts(parts)
    buf = bytearray(DOM_PENDING)
    buf.append(kind)
    buf += _i64be(first_ms)
    buf += V.leb128(len(obj))
    buf += obj
    if origin_ms != first_ms:
        buf += _i64be(origin_ms)
    return V.sha256(bytes(buf))


def encode_entry(kind, first_ms, origin_ms, parts, detail, closed):
    out = bytearray()
    out.append(CLOSED_TAG if closed is not None else OPEN_TAG)
    out.append(kind)
    out += _i64be(first_ms)
    out += _i64be(origin_ms)
    out += encode_parts(parts)
    out += encode_parts(detail)
    if closed is not None:
        closed_ms, revivable = closed
        if type(revivable) is not bool:
            _bad("revivable")
        if closed_ms < first_ms:
            _bad("closed time")
        out += _i64be(closed_ms)
        out.append(1 if revivable else 0)
    return bytes(out)


class Issue(object):
    def __init__(self, kind, first_ms, origin_ms, parts, detail=(), closed=None):
        self.kind = kind
        self.first_ms = first_ms
        self.origin_ms = origin_ms
        self.parts = tuple(parts)
        self.detail = tuple(detail)
        self.closed = closed

    def ident(self):
        return pending_id(self.kind, self.first_ms, self.origin_ms, self.parts)

    def entry(self):
        return encode_entry(
            self.kind, self.first_ms, self.origin_ms, self.parts, self.detail, self.closed
        )

    def with_closed(self, closed_ms):
        return Issue(
            self.kind,
            self.first_ms,
            self.origin_ms,
            self.parts,
            self.detail,
            (closed_ms, True),
        )

    def reopen(self, now_ms):
        if type(now_ms) is not int or now_ms <= self.first_ms or now_ms > V.I64_MAX:
            _bad("relapse time")
        return Issue(self.kind, now_ms, self.origin_ms, self.parts, self.detail, None)


def decode_entry(blob):
    if len(blob) < 18:
        _corrupt("entry")
    tag = blob[0]
    if tag not in (OPEN_TAG, CLOSED_TAG):
        _corrupt("entry tag")
    kind = blob[1]
    first = int.from_bytes(blob[2:10], "big")
    origin = int.from_bytes(blob[10:18], "big")
    parts, pos = decode_parts(blob, 18)
    detail, pos = decode_parts(blob, pos)
    closed = None
    if tag == CLOSED_TAG:
        if pos + 9 > len(blob):
            _corrupt("closed")
        closed_ms = int.from_bytes(blob[pos:pos + 8], "big")
        flag = blob[pos + 8]
        pos += 9
        if flag not in (0, 1):
            _corrupt("revivable")
        closed = (closed_ms, flag == 1)
    if pos != len(blob):
        _corrupt("trailing")
    issue = Issue(kind, first, origin, parts, detail, closed)
    if issue.entry() != blob:
        _corrupt("not canonical")
    return issue


def _check_parts(kind, parts):
    parts = tuple(bytes(part) for part in parts)
    if kind == 16:
        if len(parts) != 2:
            _bad("parts")
        _rule_bytes(parts[0].decode("utf-8"))
        _b32(parts[1], "instance")
    elif kind in (17, 20):
        if len(parts) != 2:
            _bad("parts")
        _b32(parts[0], "session")
        _b32(parts[1], "digest" if kind == 17 else "reason")
    elif kind == 18:
        if len(parts) != 3 or parts[2] not in DIM_BYTES:
            _bad("parts")
        _b32(parts[0], "grant")
        _b32(parts[1], "session")
    elif kind == 19:
        if len(parts) != 2 or len(parts[0]) != 1 or parts[0][0] not in VOID_NAME:
            _bad("parts")
        _b32(parts[1], "object")
    elif kind == 21:
        if parts != (b"anchor",):
            _bad("parts")
    else:
        _bad("kind")
    return parts


def _as_detail(detail):
    out = []
    for part in detail:
        if not isinstance(part, (bytes, bytearray)) or len(part) > 4096:
            _bad("detail")
        out.append(bytes(part))
    if len(out) > 8:
        _bad("detail")
    return tuple(out)


def open_issue(kind, first_ms, parts, detail=(), origin_ms=None):
    if origin_ms is None:
        origin_ms = first_ms
    _i64_time(first_ms, "first_ms")
    _i64_time(origin_ms, "origin_ms")
    if origin_ms > first_ms:
        _bad("origin")
    return Issue(kind, first_ms, origin_ms, _check_parts(kind, parts), _as_detail(detail), None)


def parts_16(rule_id, instance_key):
    return (_rule_bytes(rule_id), _b32(instance_key, "instance"))


def parts_17(session_id, change):
    return (_b32(session_id, "session"), _b32(change, "change"))


def parts_18(grant_id, session_id, dimension):
    if dimension not in DIMS:
        _bad("dimension")
    raw = dimension.encode("ascii")
    return (_b32(grant_id, "grant"), _b32(session_id, "session"), raw)


def parts_19(code, object_id):
    if type(code) is not int or code not in VOID_NAME:
        _bad("object code")
    return (bytes([code]), _b32(object_id, "object"))


def parts_20(session_id, reason_key):
    return (_b32(session_id, "session"), _b32(reason_key, "reason"))


def parts_21():
    return (b"anchor",)


def detail_event(level, reasons, impacts):
    """17／18／20 的 detail：層級、理由實例、影響數字。順序凍結。"""
    if type(level) is not int or not 0 <= level <= 4:
        _bad("level")
    if len(impacts) != 4:
        _bad("impacts")
    nums = []
    for n in impacts:
        if type(n) is not int or n < 0 or n > V.I64_MAX:
            _bad("impacts")
        nums.append(V.Int(n))
    ordered = sorted(reasons, key=lambda inst: E.reason_key(inst))
    return (
        bytes([level]),
        V.ce_encode(V.List(list(ordered))),
        V.ce_encode(V.List(nums)),
    )


def detail_magnitude(n):
    return (_u64(n, "magnitude").to_bytes(8, "big"),)


def void_matches(subject, code, object_id):
    name = VOID_NAME.get(code)
    if name is None or not isinstance(subject, str):
        return False
    return subject == "%s:%s" % (name, object_id.hex())


def _should_close(issue, facts):
    kind = issue.kind
    if kind == 16:
        return bool(facts.get("holds"))
    if kind == 17:
        return bool(facts.get("confirm_valid")) or bool(facts.get("rejudge_allow"))
    if kind == 18:
        return bool(facts.get("impact_empty"))
    if kind == 19:
        if facts.get("retract_counts"):
            return True
        code = issue.parts[0][0]
        if facts.get("carry_counts") and code in (1, 2):
            return True
        if facts.get("void_counts") and void_matches(facts.get("void_subject"), code, issue.parts[1]):
            return True
        return False
    if kind == 20:
        rejudge = facts.get("rejudge")
        if rejudge == "allow":
            return True
        return rejudge == "confirm" and bool(facts.get("confirm_valid"))
    if kind == 21:
        return bool(facts.get("chain_extended"))
    _bad("kind")


def _should_relapse(issue, facts):
    if issue.kind == 18:
        return bool(facts.get("impact_returned"))
    return bool(facts.get("cover_gone"))


def transition(issue, now_ms, remedy_ms=None, **facts):
    """同一步第一次出現的補救不關。18 只看影響是否清空。重開沿用 origin_ms。"""
    _i64_time(now_ms, "now")
    if remedy_ms is not None:
        _i64_time(remedy_ms, "remedy")
    if issue.closed is None:
        if remedy_ms is not None and remedy_ms == issue.first_ms:
            return "stay", issue
        if _should_close(issue, facts):
            return "close", issue.with_closed(now_ms)
        return "stay", issue
    if _should_relapse(issue, facts):
        return "relapse", issue.reopen(now_ms)
    return "stay-closed", issue


def blocking_ids(issues):
    return tuple(sorted(issue.ident().hex() for issue in issues if issue.closed is None))


def version_in_force(version, pairs):
    """pairs 是 (issue, version)。還開著的才擋住這個版本生效。"""
    raw = _b32(version, "version")
    for issue, ver in pairs:
        if issue.closed is None and _b32(ver, "version") == raw:
            return False
    return True


def within_deadline(expires_ms, t, ci):
    """一般：t >= expires 才過期。CI 再把 t+1 小時內會過期的也當失效。"""
    _i64_time(t, "t")
    if expires_ms is None:
        return True
    _i64_time(expires_ms, "expires")
    if t >= expires_ms:
        return False
    if ci:
        if t > V.I64_MAX - HOUR_MS:
            _limit("deadline")
        if t + HOUR_MS >= expires_ms:
            return False
    return True


def ratio_severity(base, removed, changed):
    if type(base) is not int or base < 0:
        _bad("base")
    if type(removed) is not int or removed < 0 or type(changed) is not int or changed < 0:
        _bad("drift")
    if base < GROUP_MIN:
        return None
    cum = removed + changed
    if cum * 100 > base * A15_HIGH_PCT:
        return "high"
    if cum * 100 > base * A15_LOW_PCT:
        return "low"
    return None


def first_parent_index(steps):
    """steps 是 (seq, parent, db_root)。parent 為 None 或 first 才入索引。"""
    index = {}
    last = -1
    for seq, parent, root in steps:
        if type(seq) is not int or seq <= last:
            _bad("seq")
        if parent not in (None, "first", "second"):
            _bad("parent")
        last = seq
        if parent == "second":
            continue
        index[_b32(root, "db_root")] = seq
    return index


def judge_a15(this_seq, steps, seals, groups, material_missing=False):
    if type(this_seq) is not int or this_seq < 1:
        _bad("seq")
    index = first_parent_index(steps)
    unbound = False
    best = None
    for seal in seals:
        if not seal.get("verified"):
            continue
        root = _b32(seal["db_root"], "db_root")
        seq = index.get(root)
        if seq is None or seq >= this_seq:
            unbound = True
            continue
        if best is None or seq > best[0]:
            best = (seq, root)
    diagnostic = "seal-unbound" if unbound else None
    if material_missing:
        return {
            "status": "unverified",
            "cause": "missing-input",
            "diagnostic": diagnostic,
            "publish_block": True,
            "needs_confirm": False,
            "baseline_seq": None,
            "baseline": None,
            "groups": [],
        }
    if best is None:
        return {
            "status": "no-baseline",
            "cause": "no-baseline",
            "diagnostic": diagnostic,
            "publish_block": False,
            "needs_confirm": False,
            "baseline_seq": None,
            "baseline": None,
            "groups": [],
        }
    rows = []
    worst = None
    rank = {None: 0, "low": 1, "high": 2}
    for table, dims, base, removed, changed in groups:
        sev = None if dims is None else ratio_severity(base, removed, changed)
        if rank[sev] > rank[worst]:
            worst = sev
        rows.append(
            {
                "table": table,
                "dims": dims,
                "base": base,
                "removed": removed,
                "changed": changed,
                "severity": sev,
            }
        )
    return {
        "status": worst or "ok",
        "cause": None,
        "diagnostic": diagnostic,
        "publish_block": False,
        "needs_confirm": worst is not None,
        "baseline_seq": best[0],
        "baseline": best[1].hex(),
        "groups": rows,
    }


def _h(n):
    return bytes([n]) * 32


def _pending_rows():
    t = DEMO_T
    inst_a = E.inv_instance_key([V.Str("note"), V.Str("zone"), V.Bytes(V.sha256(b"east"))])
    inst_b = E.inv_instance_key([V.Str("note"), V.List([V.Str("east")])])
    reason_a = E.reason_instance("a14-rate", target="clerk-1")
    reason_b = E.reason_instance("grant-exceeded-insert", table="_grants", target=_h(0x31).hex())
    reason_c = E.reason_instance("grant-exceeded-loss", table="_grants", target=_h(0x32).hex())
    detail_a = detail_event(0, [reason_a], (0, 1100, 0, 0))
    detail_b = detail_event(0, [reason_b], (1, 0, 0, 0))
    rows = []

    def add(name, issue):
        rows.append(
            {
                "name": name,
                "kind": issue.kind,
                "id": issue.ident().hex(),
                "object": encode_parts(issue.parts).hex(),
                "entry": issue.entry().hex(),
            }
        )

    p16 = parts_16("notes-unique", inst_a)
    add("k16_open", open_issue(16, t, p16, detail_magnitude(1)))
    add("k16_reopen", open_issue(16, t + 5, parts_16("notes-min", inst_b), detail_magnitude(2), origin_ms=t))
    add("k17_a", open_issue(17, t, parts_17(_h(0x11), _h(0x21)), detail_a))
    add("k17_b", open_issue(17, t + 9, parts_17(_h(0x12), _h(0x22)), detail_a, origin_ms=t))
    add("k18_insert", open_issue(18, t, parts_18(_h(0x31), _h(0x41), "insert"), detail_b))
    add("k18_loss", open_issue(18, t + 3, parts_18(_h(0x32), _h(0x42), "loss"), detail_event(1, [reason_c], (0, 0, 0, 4))))
    add("k19_claim", open_issue(19, t, parts_19(1, _h(0x51))))
    add("k19_seal", open_issue(19, t, parts_19(5, _h(0x52))))
    add("k20_a", open_issue(20, t, parts_20(_h(0x61), E.reason_key(reason_a)), detail_a))
    add("k20_b", open_issue(20, t, parts_20(_h(0x62), E.reason_key(reason_c)), detail_event(2, [reason_c], (0, 0, 1, 0))))
    add("k21_open", open_issue(21, t, parts_21()))
    add("k21_reopen", open_issue(21, t + 8, parts_21(), origin_ms=t))
    return rows


def _fall_kind():
    try:
        replace_usage(Usage(5, 0, 0, 1, 0), Usage(4, 0, 0, 1, 0))
    except J1Error as exc:
        return exc.kind
    return "allowed"


def emit_obj():
    t = DEMO_T
    cutoff = t - WINDOW_MS
    boundary = apply_window(
        [(cutoff, "clerk-1", _h(0x01), 9000), (cutoff + 1, "clerk-1", _h(0x02), 1)],
        t,
        "clerk-1",
        [],
        _h(0x09),
    )
    own_rows = [("modify", 0, 1100)]
    first = apply_window([], t, "clerk-1", own_rows, _h(0x11))
    second = apply_window(first["events"], t + 1000, "clerk-1", own_rows, _h(0x12))
    other = apply_window([(t - 1000, "other", _h(0x13), 6000)], t, "clerk-1", own_rows, _h(0x14))
    root = _h(0x10)
    other_root = _h(0x22)
    steps = [(1, None, root), (2, "second", other_root)]
    bound = judge_a15(3, steps, [{"db_root": root, "verified": True}], [("note", ["zone"], 55000, 0, 2200)])
    early = judge_a15(3, steps, [{"db_root": root, "verified": True}], [("note", ["zone"], 55000, 0, 1100)])
    exact = judge_a15(3, steps, [{"db_root": root, "verified": True}], [("note", ["zone"], 100, 3, 0)])
    high = judge_a15(3, steps, [{"db_root": root, "verified": True}], [("note", ["zone"], 100, 0, 11)])
    small = judge_a15(3, steps, [{"db_root": root, "verified": True}], [("note", ["zone"], 19, 0, 19)])
    none = judge_a15(3, steps, [], [])
    missing = judge_a15(3, steps, [], [], material_missing=True)
    unbound = judge_a15(3, steps, [{"db_root": other_root, "verified": True}], [("note", ["zone"], 55000, 0, 2200)])
    this_step = judge_a15(2, [(2, "first", other_root)], [{"db_root": other_root, "verified": True}], [])
    usage = merge_usage(None, 3, 1, 0, 0, 0)
    saturated = merge_usage(Usage(U64_MAX, 0, 0, 1, 0), 1, 0, 0, 0, 0)
    own_blob = window_blob(first["own"])
    return {
        "note": "J1 A14/A15, pending 16-21, grant usage. python3 j1_ref.py --emit",
        "a14": {
            "boundary_sum": boundary["total"],
            "boundary_times": [row[0] for row in boundary["events"]],
            "cumulative_fifths": second["total"],
            "cumulative_text": fifths_text(second["total"]),
            "cumulative_severity": second["severity"],
            "other_actor_sum": other["total"],
            "own_fifths": first["own"],
            "own_text": fifths_text(first["own"]),
            "own_blob": own_blob.hex(),
            "own_blob_hash": blob_hash(own_blob).hex(),
            "own_key": window_key(t, "clerk-1", _h(0x11)).hex(),
        },
        "a15": {
            "bound_low": bound["status"],
            "bound_block": bound["publish_block"],
            "early_status": early["status"],
            "exact_status": exact["status"],
            "high_status": high["status"],
            "small_group": small["status"],
            "no_baseline_block": none["publish_block"],
            "no_baseline_status": none["status"],
            "missing_block": missing["publish_block"],
            "unbound_block": unbound["publish_block"],
            "unbound_diagnostic": unbound["diagnostic"],
            "unbound_status": unbound["status"],
            "this_step_diagnostic": this_step["diagnostic"],
            "this_step_block": this_step["publish_block"],
        },
        "ci": {
            "normal_inside_hour": within_deadline(t + HOUR_MS, t, False),
            "ci_inside_hour": within_deadline(t + HOUR_MS, t, True),
            "ci_after_hour": within_deadline(t + HOUR_MS + 1, t, True),
        },
        "pending": _pending_rows(),
        "usage": {
            "merge": usage.encode().hex(),
            "saturated_insert": saturated.insert,
            "fall": _fall_kind(),
        },
    }


def emit_text():
    return json.dumps(emit_obj(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv):
    if argv[1:] != ["--emit"]:
        sys.stderr.write("usage: python3 j1_ref.py --emit\n")
        return 2
    sys.stdout.write(emit_text())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
