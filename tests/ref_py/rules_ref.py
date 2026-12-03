"""Independent data-quality level grader reference.

Implements the policy condition evaluator independently of the Rust engine.
This module does not read the Rust evaluator.

Evaluation rules summary:

* Pass / Fail / Unknown, plus Limit when a scan passes 4096.
* Strong Kleene. Empty All is Pass, empty Any is Fail.
* Not(Limit) stays Limit. In All, Fail absorbs Limit. In Any, Pass absorbs Limit.
  Otherwise Limit absorbs Unknown.
* And is All. Or is Any. The reason tree uses the names all and any.
* A missing field is zero values. Null is one value. int 1, num "1.0", and
  str "1" are not equal.
* PerRef picks the qualified claim with the greatest (valid_ms, claim id),
  then compares result.
* not_in_batch_with drops a claim that sits in a batch named by a counting
  claim of that kind whose subject is Batch.
* UpstreamStale looks only at direct pins.
"""

from __future__ import annotations

import copy

SCAN = 4096
MAX_LEVELS = 16
MAX_NODES = 256
MAX_DEPTH = 16
MAX_PATH = 8

PASS = "pass"
FAIL = "fail"
UNKNOWN = "unknown"
LIMIT = "limit"

OPS = {
    "all",
    "any",
    "and",
    "or",
    "not",
    "implies",
    "field",
    "nofield",
    "count",
    "claim",
    "perref",
    "notclaim",
    "noopen",
    "upstream",
}


class PolicyFault(Exception):
    def __init__(self, fault: str) -> None:
        super().__init__(fault)
        self.fault = fault


def negate(truth: str) -> str:
    if truth == PASS:
        return FAIL
    if truth == FAIL:
        return PASS
    return truth


def all_truth(truths: list[str]) -> str:
    if FAIL in truths:
        return FAIL
    if LIMIT in truths:
        return LIMIT
    if UNKNOWN in truths:
        return UNKNOWN
    return PASS


def any_truth(truths: list[str]) -> str:
    if PASS in truths:
        return PASS
    if LIMIT in truths:
        return LIMIT
    if UNKNOWN in truths:
        return UNKNOWN
    return FAIL


def node(op: str, truth: str, code: str, children: list | None = None, claims: list | None = None) -> dict:
    return {
        "op": op,
        "truth": truth,
        "code": code,
        "claims": list(claims or []),
        "children": list(children or []),
    }


def good_name(text: object) -> bool:
    return isinstance(text, str) and 1 <= len(text) <= 64 and "\0" not in text


def parse_path(text: object) -> list[tuple[str, bool]]:
    if not isinstance(text, str) or text == "" or len(text) > 512 or "\0" in text:
        raise PolicyFault("bad_path")
    segs: list[tuple[str, bool]] = []
    for part in text.split("."):
        if part == "":
            raise PolicyFault("bad_path")
        each = part.endswith("[]")
        name = part[:-2] if each else part
        if name == "" or len(name) > 255 or "[" in name or "]" in name or "\0" in name:
            raise PolicyFault("bad_path")
        segs.append((name, each))
    if not segs or len(segs) > MAX_PATH:
        raise PolicyFault("bad_path")
    return segs


def _num_ok(text: str) -> bool:
    if text == "" or any(ch in text for ch in " \t\n"):
        return False
    body = text[1:] if text[0] == "-" else text
    if body == "" or body[0] == "+":
        return False
    exp = None
    for mark in ("e", "E"):
        if mark in body:
            head, exp = body.split(mark, 1)
            body = head
            break
    if exp is not None:
        if exp == "" or exp[0] not in "+-" and not exp[0].isdigit():
            return False
        digits = exp[1:] if exp[0] in "+-" else exp
        if digits == "" or not digits.isdigit():
            return False
    if "." in body:
        whole, frac = body.split(".", 1)
        if frac == "" or not frac.isdigit():
            return False
    else:
        whole = body
    if whole == "":
        return False
    if whole[0] == "0" and whole != "0":
        return False
    return whole.isdigit()


def freeze(value: object) -> tuple:
    if not isinstance(value, dict) or "t" not in value:
        raise PolicyFault("param")
    tag = value["t"]
    if tag == "null":
        return ("null",)
    if tag == "bool":
        if not isinstance(value.get("v"), bool):
            raise PolicyFault("param")
        return ("bool", value["v"])
    if tag == "int":
        number = value.get("v")
        if not isinstance(number, int) or isinstance(number, bool):
            raise PolicyFault("param")
        if number < -9223372036854775808 or number > 9223372036854775807:
            raise PolicyFault("param")
        return ("int", number)
    if tag == "num":
        text = value.get("v")
        if not isinstance(text, str) or not _num_ok(text):
            raise PolicyFault("param")
        return ("num", text)
    if tag == "str":
        text = value.get("v")
        if not isinstance(text, str) or "\0" in text:
            raise PolicyFault("param")
        return ("str", text)
    if tag == "bytes":
        text = value.get("v")
        if not isinstance(text, str):
            raise PolicyFault("param")
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise PolicyFault("param") from exc
        return ("bytes", raw)
    if tag == "list":
        items = value.get("v")
        if not isinstance(items, list):
            raise PolicyFault("param")
        return ("list", tuple(freeze(item) for item in items))
    if tag == "map":
        pairs = value.get("v")
        if not isinstance(pairs, list):
            raise PolicyFault("param")
        seen = set()
        frozen = []
        for pair in pairs:
            if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str):
                raise PolicyFault("param")
            if pair[0] in seen or "\0" in pair[0]:
                raise PolicyFault("param")
            seen.add(pair[0])
            frozen.append((pair[0], freeze(pair[1])))
        return ("map", tuple(frozen))
    if tag == "ref":
        text = value.get("v")
        if not isinstance(text, str) or text == "":
            raise PolicyFault("param")
        return ("ref", text)
    raise PolicyFault("param")


def values_equal(left: dict, right: dict) -> bool:
    return freeze(left) == freeze(right)


def _u32(number: object) -> int:
    if not isinstance(number, int) or isinstance(number, bool):
        raise PolicyFault("param")
    if number < 0 or number > 4294967295:
        raise PolicyFault("param")
    return number


def _pairs(raw: object, consts_unused: bool = False) -> list[tuple[str, dict]]:
    del consts_unused
    if not isinstance(raw, list):
        raise PolicyFault("param")
    names = []
    out = []
    for pair in raw:
        if not isinstance(pair, list) or len(pair) != 2 or not good_name(pair[0]):
            raise PolicyFault("param")
        if pair[0] in names:
            raise PolicyFault("param")
        names.append(pair[0])
        freeze(pair[1])
        out.append((pair[0], pair[1]))
    out.sort(key=lambda item: item[0])
    return out


def _walk(cond: object, depth: int, counter: list[int], consts: dict) -> None:
    if not isinstance(cond, dict):
        raise PolicyFault("unknown_kind")
    op = cond.get("op")
    if op not in OPS:
        raise PolicyFault("unknown_kind")
    if depth > MAX_DEPTH:
        raise PolicyFault("depth")
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise PolicyFault("nodes")
    if op in ("all", "any", "and", "or"):
        args = cond.get("args")
        if not isinstance(args, list):
            raise PolicyFault("param")
        for child in args:
            _walk(child, depth + 1, counter, consts)
        return
    if op == "not":
        if "arg" not in cond:
            raise PolicyFault("param")
        _walk(cond["arg"], depth + 1, counter, consts)
        return
    if op == "implies":
        _walk(cond.get("if"), depth + 1, counter, consts)
        _walk(cond.get("then"), depth + 1, counter, consts)
        return
    if op in ("field", "nofield", "count"):
        parse_path(cond.get("path"))
        if op == "field":
            if cond.get("cmp") not in ("eq", "ne"):
                raise PolicyFault("param")
            freeze(cond.get("value"))
        elif op == "nofield":
            freeze(cond.get("eq"))
        else:
            ge = _u32(cond.get("ge"))
            le = _u32(cond.get("le"))
            if ge > le:
                raise PolicyFault("param")
        return
    if op == "claim":
        _claim_common(cond, consts, need_result=False)
        bound = cond.get("bound")
        if bound not in ("content", "any"):
            raise PolicyFault("param")
        _u32(cond.get("count_ge"))
        distinct = cond.get("distinct_families")
        if distinct is not None:
            _u32(distinct)
        if not isinstance(cond.get("family_not_writer", False), bool):
            raise PolicyFault("param")
        return
    if op == "perref":
        if not good_name(cond.get("ns")):
            raise PolicyFault("param")
        freeze(cond.get("result"))
        _claim_common(cond, consts, need_result=False)
        if not isinstance(cond.get("family_not_writer", False), bool):
            raise PolicyFault("param")
        return
    if op == "notclaim":
        if not good_name(cond.get("kind")):
            raise PolicyFault("param")
        return
    if op == "noopen":
        if not good_name(cond.get("open")) or not good_name(cond.get("close")):
            raise PolicyFault("param")
        roles = cond.get("close_roles")
        if not isinstance(roles, list):
            raise PolicyFault("param")
        for role in roles:
            if not good_name(role):
                raise PolicyFault("param")
        severities = cond.get("severity_in")
        if not isinstance(severities, list):
            raise PolicyFault("param")
        for item in severities:
            freeze(item)
        return
    if op == "upstream":
        return
    raise PolicyFault("unknown_kind")


def _batch_kind(cond: dict) -> None:
    kind = cond.get("not_in_batch_with")
    if kind is not None and not good_name(kind):
        raise PolicyFault("param")


def _claim_common(cond: dict, consts: dict, need_result: bool) -> None:
    del need_result
    if not good_name(cond.get("kind")):
        raise PolicyFault("param")
    _pairs(cond.get("eq", []))
    _batch_kind(cond)
    spec = cond.get("spec_eq")
    if spec is not None:
        if not good_name(spec) or spec not in consts:
            raise PolicyFault("param")


def validate(policy: dict) -> str | None:
    try:
        if not isinstance(policy, dict):
            return "param"
        if policy.get("version") != 1:
            return "version"
        levels = policy.get("levels")
        if not isinstance(levels, list) or not levels or len(levels) > MAX_LEVELS:
            return "levels"
        for index, level in enumerate(levels):
            if not isinstance(level, dict):
                return "levels"
            if level.get("id") != index or not good_name(level.get("name")):
                return "levels"
            require = level.get("require")
            if index == 0:
                if require is not None:
                    return "levels"
            elif require is None:
                return "levels"
        flags = policy.get("flags", [])
        if not isinstance(flags, list):
            return "param"
        seen = set()
        for pair in flags:
            if not isinstance(pair, list) or len(pair) != 2 or not good_name(pair[0]):
                return "param"
            if pair[0] in seen:
                return "param"
            seen.add(pair[0])
        consts = policy.get("consts", {})
        if not isinstance(consts, dict):
            return "param"
        for name, raw in consts.items():
            if not good_name(name) or not isinstance(raw, str):
                return "param"
            try:
                blob = bytes.fromhex(raw)
            except ValueError:
                return "param"
            if not blob or len(blob) > 1024:
                return "param"
        counter = [0]
        for level in levels:
            if level.get("require") is not None:
                _walk(level["require"], 1, counter, consts)
        for _, cond in flags:
            _walk(cond, 1, counter, consts)
        return None
    except PolicyFault as exc:
        return exc.fault


def _hex(text: object) -> str:
    if not isinstance(text, str):
        raise PolicyFault("param")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise PolicyFault("param") from exc
    if len(raw) != 32:
        raise PolicyFault("param")
    return raw.hex()


def _body_has(claim: dict, name: str, expect: dict) -> bool:
    for key, value in claim.get("body", []):
        if key == name and values_equal(value, expect):
            return True
    return False


def _body_get(claim: dict, name: str):
    for key, value in claim.get("body", []):
        if key == name:
            return value
    return None


def _spec_ok(claim: dict, spec_eq: str | None, consts: dict) -> bool:
    if spec_eq is None:
        return True
    got = claim.get("spec")
    if got is None:
        return False
    return bytes.fromhex(got) == bytes.fromhex(consts[spec_eq])


def _binds(claim: dict, record: dict, bound: str) -> bool:
    subject = claim.get("subject") or {}
    if subject.get("type") != "version":
        return False
    if subject.get("table") != record["table"] or subject.get("id") != record["id"]:
        return False
    if bound == "content":
        return subject.get("hash") == record["hash"]
    return True


def _signer(actors: dict, actor: str) -> tuple[str, str | None]:
    info = actors.get(actor)
    if not info:
        return ("missing", None)
    family = info.get("family")
    if family is None:
        return ("missing", None)
    if family == "unattributed":
        return ("unattributed", None)
    return ("named", family)


def _outside(actors: dict, names: set[str], actor: str) -> bool:
    status, family = _signer(actors, actor)
    if status != "named":
        return True
    return family not in names


def _named_fams(claims: list[dict], actors: dict) -> set[str]:
    found = set()
    for claim in claims:
        status, family = _signer(actors, claim.get("actor", ""))
        if status == "named" and family is not None:
            found.add(family)
    return found


def _bad_batches(claims: list[dict], kind: str) -> tuple[set[str], bool]:
    """Batch ids named by readable claims, and whether a ban is unreadable.

    A counting claim of `kind` that is masked, or whose kind was not read,
    poisons a Pass. A result that is already Fail stays Fail.
    """
    found = set()
    poisoned = False
    for claim in claims:
        if not claim.get("counts"):
            continue
        readable = claim.get("readable", True)
        got = claim.get("kind")
        if not readable or got is None:
            if got is None or got == kind:
                poisoned = True
            continue
        if got != kind:
            continue
        subject = claim.get("subject") or {}
        if subject.get("type") == "batch":
            found.add(subject.get("id"))
    return found, poisoned


def _pool(cx: dict) -> str:
    if cx["claims_unreadable"]:
        return "unreadable"
    if len(cx["claims"]) > SCAN:
        return "limit"
    return "ready"


class _Cx:
    def __init__(self, record, claims, claims_unreadable, writers, actors, upstream, consts):
        self.record = record
        self.claims = claims
        self.claims_unreadable = claims_unreadable
        self.writers = writers
        self.actors = actors
        self.upstream = upstream
        self.consts = consts
        self._bad: dict[str, set[str]] = {}
        self._ban_poison: dict[str, bool] = {}

    def bad(self, kind: str) -> set[str]:
        if kind not in self._bad:
            ids, poisoned = _bad_batches(self.claims, kind)
            self._bad[kind] = ids
            self._ban_poison[kind] = poisoned
        return self._bad[kind]

    def ban_poisoned(self, kind: str) -> bool:
        self.bad(kind)
        return self._ban_poison[kind]


def _slot(record: dict, name: str):
    fields = record.get("fields") or {}
    if name not in fields:
        return ("missing", None)
    slot = fields[name]
    kind = slot.get("slot")
    if kind == "missing":
        return ("missing", None)
    if kind == "unreadable":
        return ("unreadable", None)
    if kind == "value":
        return ("value", slot.get("value"))
    raise PolicyFault("param")


def _lookup(value: dict, name: str):
    if value.get("t") != "map":
        return None
    for key, child in value.get("v") or []:
        if key == name:
            return child
    return None


def expand(record: dict, path: list[tuple[str, bool]]) -> tuple[str, list]:
    current: list[tuple[str, dict | None]] = [("rec", None)]
    unread = False
    seen = 0
    for name, each in path:
        nxt = []
        for kind, val in current:
            if kind == "rec":
                slot, got = _slot(record, name)
                if slot == "missing":
                    continue
                if slot == "unreadable":
                    unread = True
                    continue
            else:
                assert val is not None
                got = _lookup(val, name)
                if got is None:
                    continue
            assert got is not None
            if each:
                if got.get("t") != "list":
                    continue
                items = got.get("v") or []
            else:
                items = [got]
            for item in items:
                seen += 1
                if seen > SCAN:
                    return ("limit", [])
                nxt.append(("val", item))
        current = nxt
    if unread:
        return ("unread", [])
    return ("values", [val for _, val in current if val is not None])


def _field_node(op: str, status: str, values: list, decide) -> dict:
    if status == "limit":
        return node(op, LIMIT, "limit")
    if status == "unread":
        return node(op, UNKNOWN, "unread")
    return decide(values)


def eval_field(record: dict, cond: dict) -> dict:
    status, values = expand(record, parse_path(cond["path"]))

    def decide(vals: list) -> dict:
        if not vals:
            return node("field", FAIL, "absent")
        expect = cond["value"]
        for item in vals:
            same = values_equal(item, expect)
            ok = same if cond["cmp"] == "eq" else not same
            if not ok:
                return node("field", FAIL, "mismatch")
        return node("field", PASS, PASS)

    return _field_node("field", status, values, decide)


def eval_nofield(record: dict, cond: dict) -> dict:
    status, values = expand(record, parse_path(cond["path"]))

    def decide(vals: list) -> dict:
        for item in vals:
            if values_equal(item, cond["eq"]):
                return node("nofield", FAIL, "mismatch")
        return node("nofield", PASS, PASS)

    return _field_node("nofield", status, values, decide)


def eval_count(record: dict, cond: dict) -> dict:
    status, values = expand(record, parse_path(cond["path"]))

    def decide(vals: list) -> dict:
        count = len(vals)
        if cond["ge"] <= count <= cond["le"]:
            return node("count", PASS, PASS)
        return node("count", FAIL, FAIL)

    return _field_node("count", status, values, decide)


def _base_candidates(cx: _Cx, cond: dict, subject_ok) -> list[dict]:
    found = []
    batch = cond.get("not_in_batch_with")
    bad = cx.bad(batch) if batch else set()
    for claim in cx.claims:
        if not claim.get("counts") or not claim.get("readable", True):
            continue
        if claim.get("kind") != cond.get("kind"):
            continue
        if not subject_ok(claim):
            continue
        if any(not _body_has(claim, name, expect) for name, expect in cond.get("eq") or []):
            continue
        if not _spec_ok(claim, cond.get("spec_eq"), cx.consts):
            continue
        if batch and any(item in bad for item in claim.get("batches") or []):
            continue
        found.append(claim)
    return found


def _apply_family(cx: _Cx, cond: dict, cands: list[dict], count_ge: int, distinct):
    del count_ge, distinct
    if not cond.get("family_not_writer"):
        return ("ready", cands, "")
    writers = cx.writers
    if writers[0] != "families":
        # The qualifier uses the writer set. An unknown set is Unknown
        # even when no readable candidate is left.
        return ("unknown", [], "")
    names = writers[1]
    kept = [claim for claim in cands if _outside(cx.actors, names, claim.get("actor", ""))]
    return ("ready", kept, "")


def _pool_of(cx: _Cx) -> str:
    return _pool({"claims_unreadable": cx.claims_unreadable, "claims": cx.claims})


def _hidden_target(cx: _Cx, kind: str) -> bool:
    """Counting, unreadable, and the kind is `kind` or was not read.

    Time and subject were not read, so the claim may be newer than a Pass.
    A mismatch stays Fail: Fail stops the ladder, the same as Unknown.
    """
    for claim in cx.claims:
        if not claim.get("counts") or claim.get("readable", True):
            continue
        got = claim.get("kind")
        if got is None or got == kind:
            return True
    return False


def _unread_could(cx: _Cx, kinds: set[str]) -> bool:
    """A counting claim whose kind was not read, or whose kind is relevant, and whose body is not readable.

    Kind None can still be one of `kinds`. A known other kind cannot.
    """
    for claim in cx.claims:
        if not claim.get("counts"):
            continue
        if claim.get("readable", True) and claim.get("kind") is not None:
            continue
        kind = claim.get("kind")
        if kind is None or kind in kinds:
            return True
    return False


def eval_claim(cx: _Cx, cond: dict) -> dict:
    state = _pool_of(cx)
    if state == "unreadable":
        return node("claim", UNKNOWN, "unread")
    if state == "limit":
        return node("claim", LIMIT, "limit")
    cands = _base_candidates(cx, cond, lambda claim: _binds(claim, cx.record, cond["bound"]))
    mode, qualified, early = _apply_family(cx, cond, cands, cond["count_ge"], cond.get("distinct_families"))
    if mode == "unknown":
        return node("claim", UNKNOWN, "unknown")
    if mode == "pass":
        return node("claim", PASS, PASS)
    if mode == "fail":
        return node("claim", FAIL, early)
    ids = sorted({claim["id"] for claim in qualified})
    distinct = cond.get("distinct_families")
    short = len({claim.get("actor") for claim in qualified}) < cond["count_ge"]
    if not short and distinct is not None and len(_named_fams(qualified, cx.actors)) < distinct:
        short = True
    if short:
        if _unread_could(cx, {cond["kind"]}):
            return node("claim", UNKNOWN, "unknown", claims=ids)
        code = "absent" if not qualified else FAIL
        return node("claim", FAIL, code, claims=ids)
    batch = cond.get("not_in_batch_with")
    if batch and cx.ban_poisoned(batch):
        return node("claim", UNKNOWN, "unknown", claims=ids)
    return node("claim", PASS, PASS, claims=ids)


def eval_notclaim(cx: _Cx, kind: str) -> dict:
    state = _pool_of(cx)
    if state == "unreadable":
        return node("notclaim", UNKNOWN, "unread")
    if state == "limit":
        return node("notclaim", LIMIT, "limit")
    matched = []
    poisoned = False
    for claim in cx.claims:
        if not claim.get("counts"):
            continue
        if not claim.get("readable", True) or claim.get("kind") is None:
            if claim.get("kind") is None or claim.get("kind") == kind:
                poisoned = True
            continue
        if claim.get("kind") != kind:
            continue
        if not _binds(claim, cx.record, "any"):
            continue
        matched.append(claim)
    if matched:
        return node("notclaim", FAIL, FAIL, claims=sorted({claim["id"] for claim in matched}))
    if poisoned:
        return node("notclaim", UNKNOWN, "unread")
    return node("notclaim", PASS, PASS)


def _role(actors: dict, actor: str):
    info = actors.get(actor)
    if not info:
        return None
    return info.get("role")


def eval_noopen(cx: _Cx, cond: dict) -> dict:
    state = _pool_of(cx)
    if state == "unreadable":
        return node("noopen", UNKNOWN, "unread")
    if state == "limit":
        return node("noopen", LIMIT, "limit")
    poisoned = False
    opens = []
    severities = cond.get("severity_in") or []
    roles = set(cond.get("close_roles") or [])
    for claim in cx.claims:
        if not claim.get("counts"):
            continue
        if not claim.get("readable", True) or claim.get("kind") is None:
            if claim.get("kind") is None or claim.get("kind") == cond["open"]:
                poisoned = True
            continue
        if claim.get("kind") != cond["open"]:
            continue
        if not _binds(claim, cx.record, "any"):
            continue
        severity = _body_get(claim, "severity")
        if severity is None or not any(values_equal(severity, item) for item in severities):
            continue
        opens.append(claim)
    failed = []
    used = []
    for opened in opens:
        closer = None
        for claim in cx.claims:
            if not claim.get("counts") or not claim.get("readable", True):
                continue
            if claim.get("kind") != cond["close"]:
                continue
            subject = claim.get("subject") or {}
            if subject.get("type") != "claim" or subject.get("id") != opened["id"]:
                continue
            if _role(cx.actors, claim.get("actor", "")) not in roles:
                continue
            closer = claim
            break
        if closer is None:
            failed.append(opened)
        else:
            used.extend([opened["id"], closer["id"]])
    if failed:
        return node("noopen", FAIL, FAIL, claims=sorted({claim["id"] for claim in failed}))
    if poisoned:
        return node("noopen", UNKNOWN, "unread")
    return node("noopen", PASS, PASS, claims=sorted(set(used)))


def _per_qualified(cx: _Cx, cond: dict, key: str, names: set[str] | None) -> list[dict]:
    found = []
    batch = cond.get("not_in_batch_with")
    bad = cx.bad(batch) if batch else set()
    for claim in cx.claims:
        if not claim.get("counts") or not claim.get("readable", True):
            continue
        if claim.get("kind") != cond.get("kind"):
            continue
        subject = claim.get("subject") or {}
        if subject.get("type") != "key" or subject.get("ns") != cond["ns"] or subject.get("key") != key:
            continue
        if any(not _body_has(claim, name, expect) for name, expect in cond.get("eq") or []):
            continue
        if not _spec_ok(claim, cond.get("spec_eq"), cx.consts):
            continue
        if batch and any(item in bad for item in claim.get("batches") or []):
            continue
        if names is not None and not _outside(cx.actors, names, claim.get("actor", "")):
            continue
        found.append(claim)
    return found


def eval_perref(cx: _Cx, cond: dict) -> dict:
    unread = set(cx.record.get("refs_unreadable") or [])
    if cond["ns"] in unread:
        return node("perref", UNKNOWN, "unread")
    keys = list((cx.record.get("refs") or {}).get(cond["ns"]) or [])
    if not keys:
        return node("perref", PASS, PASS)
    state = _pool_of(cx)
    if state == "unreadable":
        return node("perref", UNKNOWN, "unread")
    if state == "limit":
        return node("perref", LIMIT, "limit")
    names = None
    writers_unknown = False
    if cond.get("family_not_writer"):
        if cx.writers[0] != "families":
            writers_unknown = True
        else:
            names = cx.writers[1]
    truths = []
    codes = []
    used = []
    for key in keys:
        if writers_unknown:
            truths.append(UNKNOWN)
            codes.append("unknown")
            continue
        qualified = _per_qualified(cx, cond, key, names)
        if not qualified:
            if _unread_could(cx, {cond["kind"]}):
                truths.append(UNKNOWN)
                codes.append("unknown")
            else:
                truths.append(FAIL)
                codes.append("absent")
            continue
        best = max(qualified, key=lambda claim: (claim.get("valid_ms", 0), bytes.fromhex(claim["id"])))
        used.append(best["id"])
        got = _body_get(best, "result")
        if got is not None and values_equal(got, cond["result"]):
            # Pass would raise the level. A counting unreadable claim of this
            # kind, or of an unread kind, may be newer. A hidden batch ban may
            # disqualify the claim. A mismatch stays Fail.
            batch = cond.get("not_in_batch_with")
            if _hidden_target(cx, cond["kind"]) or (batch and cx.ban_poisoned(batch)):
                truths.append(UNKNOWN)
                codes.append("unknown")
            else:
                truths.append(PASS)
                codes.append(PASS)
        else:
            truths.append(FAIL)
            codes.append("mismatch")
    if FAIL in truths:
        code = "mismatch" if "mismatch" in codes else "absent"
        return node("perref", FAIL, code, claims=sorted(set(used)))
    if UNKNOWN in truths:
        return node("perref", UNKNOWN, "unknown", claims=sorted(set(used)))
    return node("perref", PASS, PASS, claims=sorted(set(used)))


def eval_upstream(cx: _Cx) -> dict:
    record = cx.record
    if record.get("pins_unreadable"):
        return node("upstream", UNKNOWN, "unread")
    pins = list(record.get("pins") or [])
    if not pins:
        return node("upstream", FAIL, FAIL)
    for pin in pins:
        key = (pin.get("table"), pin.get("id"))
        target = cx.upstream.get(key, "absent")
        if target == "absent" or target == "unreadable" or target != pin.get("hash"):
            return node("upstream", PASS, "stale")
    return node("upstream", FAIL, FAIL)


def eval_cond(cond: dict, cx: _Cx) -> dict:
    op = cond["op"]
    if op in ("all", "any", "and", "or"):
        children = [eval_cond(child, cx) for child in cond.get("args") or []]
        truths = [child["truth"] for child in children]
        if op in ("all", "and"):
            truth = all_truth(truths)
            name = "all"
        else:
            truth = any_truth(truths)
            name = "any"
        return node(name, truth, truth, children)
    if op == "not":
        child = eval_cond(cond["arg"], cx)
        truth = negate(child["truth"])
        return node("not", truth, truth, [child])
    if op == "implies":
        left = eval_cond(cond["if"], cx)
        right = eval_cond(cond["then"], cx)
        truth = any_truth([negate(left["truth"]), right["truth"]])
        return node("implies", truth, truth, [left, right])
    if op == "field":
        return eval_field(cx.record, cond)
    if op == "nofield":
        return eval_nofield(cx.record, cond)
    if op == "count":
        return eval_count(cx.record, cond)
    if op == "claim":
        return eval_claim(cx, cond)
    if op == "perref":
        return eval_perref(cx, cond)
    if op == "notclaim":
        return eval_notclaim(cx, cond["kind"])
    if op == "noopen":
        return eval_noopen(cx, cond)
    if op == "upstream":
        return eval_upstream(cx)
    raise PolicyFault("unknown_kind")


def _writers(raw) -> tuple:
    if not isinstance(raw, dict):
        raise PolicyFault("param")
    status = raw.get("status")
    if status == "families":
        names = raw.get("names") or []
        return ("families", set(names))
    if status == "unknown":
        return ("unknown", set())
    if status == "unreadable":
        return ("unreadable", set())
    raise PolicyFault("param")


def _upstream(raw) -> dict:
    out = {}
    for row in raw or []:
        state = row.get("state")
        out[(row.get("table"), row.get("id"))] = state
    return out


def grade_case(case: dict) -> dict:
    policy = case.get("policy")
    if policy is None:
        return {"outcome": "off"}
    fault = validate(policy)
    if fault:
        return {"outcome": "policy_fault", "fault": fault}
    record = case.get("record") or {}
    if not record.get("readable", True):
        return {"outcome": "unreadable"}
    cx = _Cx(
        record,
        list(case.get("claims") or []),
        bool(case.get("claims_unreadable")),
        _writers(case.get("writers") or {"status": "families", "names": []}),
        case.get("actors") or {},
        _upstream(case.get("upstream")),
        policy.get("consts") or {},
    )
    why_levels = []
    achieved = 0
    achieved_name = policy["levels"][0]["name"]
    for level in policy["levels"][1:]:
        current = eval_cond(level["require"], cx)
        why_levels.append({"id": level["id"], "name": level["name"], "node": current})
        if current["truth"] != PASS:
            break
        achieved = level["id"]
        achieved_name = level["name"]
    flags = []
    pairs = list(policy.get("flags") or [])
    pairs.sort(key=lambda item: item[0])
    for name, cond in pairs:
        flags.append({"name": name, "node": eval_cond(cond, cx)})
    return {
        "outcome": "graded",
        "level": achieved,
        "name": achieved_name,
        "levels": why_levels,
        "flags": flags,
    }
