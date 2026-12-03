# -*- coding: utf-8 -*-
"""Claim-status reference implementation (``src/evidence/status.rs``).

Independent of ``tests/v01/status.rs``. Implements claim status, gate stamps,
grant signature verification, and ``PurgeHeld`` transitions.
``judge(..., model="harness")`` transcribes the claim path of the standalone
grading oracle so tests can compare any model differences explicitly.

Domain strings are copied from ``tests/ref_py/names.py`` with PREFIX set to
``cretula``. ``KIND_RE`` and ``CODE_RE`` are copied from
``tests/ref_py/evidence_ref.py``. Reason codes follow ``systables::reason_code``
(the engine), not ``CODE_RE``: the legacy evidence reference accepts digits.

This module does not recompute CE or batch Merkle roots. ``canonical=False``
stands in for a row that is not canonical or is over the size cap, the same
stand-in the standalone grading oracle uses. Batch roots are the ids the caller supplies.
``tests/e4_t3_vectors.rs`` rebuilds each vector with real keys, ids, and
roots and compares the engine with the ``design`` reasons.

``model="harness"`` differs in two places:

- ``first_seen_ms < 1`` is malformed for every claim; the engine asks for a
  first event time only on an automation confirm.
- a batch seal covers when ``batch_seal_ok`` and ``automation_owns`` hold;
  the engine covers only through ``check_batch`` with the automation rule
  (no items, no sessions, only automation's own confirm and retract).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# --- copied from tests/ref_py/names.py ---

PREFIX = b"cretula"
NAME = PREFIX.decode("ascii")


def domain(tail: str) -> bytes:
    """b'{PREFIX}/v1/{tail}\\0'."""
    return PREFIX + b"/v1/" + tail.encode("ascii") + b"\0"


DOM_BATCH = domain("batch")
DOM_CLAIM = domain("claim")
DOM_CLAIM_SIG = domain("claim-sig")
DOM_GRANT = domain("grant")
DOM_SEAL = domain("seal")

# Copied from tests/ref_py/evidence_ref.py.
KIND_RE = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)
CODE_RE = re.compile(r"[a-z0-9._:-]{1,64}", re.ASCII)

REASONS = (
    "malformed",
    "unknown-actor",
    "bad-signature",
    "unsigned",
    "key-revoked",
    "session-reverted",
    "retracted",
    "superseded",
    "confirmation-expired",
)

RESERVED = ("owner", "maintainer", "release", "automation", "unattributed")
ROLES = ("owner", "maintainer", "release", "automation")
AUTOMATION_CONFIRM_MAX_MS = 30 * 24 * 60 * 60 * 1000
I64_MAX = 2**63 - 1
MAX_REASON = 32
MAX_BODY_FIELDS = 32
MAX_BODY_BYTES = 64
MAX_BODY_LIST = 256
MAX_PURGE_TARGETS = 4096
_RANK = {"low": 0, "high": 1, "critical": 2}


def hid(n: int) -> bytes:
    """First eight bytes are ``n`` as big-endian u64. Matches ``v01::model::hid``."""
    if n < 0 or n > 2**64 - 1:
        raise ValueError("hid out of range")
    return int(n).to_bytes(8, "big") + bytes(24)


def is_name(text: str) -> bool:
    return isinstance(text, str) and KIND_RE.fullmatch(text) is not None


def is_code(text: str) -> bool:
    return isinstance(text, str) and CODE_RE.fullmatch(text) is not None


def is_actor(text: str) -> bool:
    return text != "unattributed" and is_code(text)


def reason_code(text: str) -> bool:
    """``systables::reason_code``: 1..32 bytes, ``a-z`` words joined by a single ``-``.

    Stricter than ``CODE_RE`` copied from ``evidence_ref.py`` (that pattern
    allows digits). The engine and ``status.rs`` both use this rule.
    """
    if not isinstance(text, str) or not text:
        return False
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError:
        return False
    if len(raw) > MAX_REASON:
        return False
    return all(part and all("a" <= ch <= "z" for ch in part) for part in text.split("-"))


def record_key_ok(table: str, rid: str) -> bool:
    if not isinstance(table, str) or not isinstance(rid, str):
        return False
    tb, ib = table.encode("utf-8"), rid.encode("utf-8")
    return 1 <= len(tb) <= 128 and b"\0" not in tb and 1 <= len(ib) <= 512 and b"\0" not in ib


def automation_expiry_ok(event_ms: Optional[int], expires_ms: Optional[int]) -> bool:
    """Require ``event_ms < expires_ms <= event_ms + 30 days`` where ``event_ms`` is first appearance.

    When ``expires_ms`` is present and ``event_ms + 30 days`` overflows i64,
    raise ``ValueError`` (Limit) rather than saturating.
    """
    if event_ms is None or expires_ms is None:
        return False
    if not isinstance(event_ms, int) or not isinstance(expires_ms, int):
        return False
    if event_ms > I64_MAX - AUTOMATION_CONFIRM_MAX_MS:
        raise ValueError("Limit: automation window")
    return expires_ms > event_ms and expires_ms <= event_ms + AUTOMATION_CONFIRM_MAX_MS


def confirm_ceiling(actor: str) -> Optional[str]:
    if actor == "owner":
        return "high"
    if actor in ("maintainer", "automation"):
        return "low"
    return None


def within_ceiling(actor: str, recomputed: str) -> bool:
    """False means ``over-ceiling``. Body severity is not read."""
    cap = confirm_ceiling(actor)
    if cap is None or recomputed not in _RANK:
        return False
    return _RANK[recomputed] <= _RANK[cap]


@dataclass
class Sig:
    kind: str  # none, ok, bad
    key: Optional[int] = None

    @property
    def ok_key(self) -> Optional[int]:
        return self.key if self.kind == "ok" else None


@dataclass
class Actor:
    name: str
    family: str
    role: str
    keys: Tuple[int, ...] = ()
    revoked_keys: Tuple[int, ...] = ()


@dataclass
class Anchor:
    owners: Tuple[int, ...] = ()
    owner_revoked: Tuple[int, ...] = ()
    maintainers: Tuple[int, ...] = ()
    maintainer_revoked: Tuple[int, ...] = ()
    automation: Tuple[int, ...] = ()
    automation_revoked: Tuple[int, ...] = ()


@dataclass
class Claim:
    n: int
    kind: str
    subject: Tuple[Any, ...]
    actor: str
    valid_ms: int
    first_seen_ms: Optional[int]
    body: Tuple[Tuple[str, Any], ...]
    session: int
    supersedes: Optional[int]
    sig: Sig
    readable: bool = True
    kind_hidden: bool = False
    record_hash: int = 0
    spec: Optional[bytes] = None
    canonical: bool = True
    targets: Optional[Tuple[Tuple[str, str, int], ...]] = None

    @property
    def id(self) -> bytes:
        return hid(self.n)


@dataclass
class Item:
    table: str
    row: int
    hash: int


@dataclass
class Batch:
    n: int
    actor: str
    claims: Tuple[int, ...] = ()
    sessions: Tuple[int, ...] = ()
    items: Tuple[Item, ...] = ()


@dataclass
class Seal:
    n: int
    scope: str
    root: int
    actor: str
    seq: int = 0
    prev: Optional[int] = None
    chain_release: bool = False
    bad_scope: bool = False
    sig: Sig = field(default_factory=lambda: Sig("none"))
    on_chain: bool = False


@dataclass
class Session:
    n: int
    actor: str
    touched: Tuple[Tuple[str, str], ...] = ()


@dataclass
class Adopt:
    table: str
    rid: str
    to_actor: str


@dataclass
class Snapshot:
    as_of_ms: int
    actors: Tuple[Actor, ...]
    anchor: Anchor
    claims: Tuple[Claim, ...]
    batches: Tuple[Batch, ...]
    seals: Tuple[Seal, ...]
    sessions: Tuple[Session, ...] = ()
    reverts: Tuple[int, ...] = ()
    adopts: Tuple[Adopt, ...] = ()
    suspends: Tuple[int, ...] = ()
    held: Tuple[int, ...] = ()

    def batch_by_root(self) -> Dict[int, Batch]:
        return {b.n: b for b in self.batches}


@dataclass
class KeyRec:
    who: Tuple[str, ...]
    revoked: bool


@dataclass
class Trust:
    """``knows_actor`` / ``may_sign`` / ``was_key_of`` over integer key ids.

    Built like ``status.rs`` ``index_keys`` (and ``TrustView`` for the claim
    path). Release cuts are not stored: they do not change these three queries.
    """

    keys: Dict[int, KeyRec]
    actors: set
    known_role: set

    def knows_actor(self, name: str) -> bool:
        return name in self.actors or name in self.known_role

    def _who_is(self, who: Tuple[str, ...], actor: str) -> bool:
        if who[0] == "actor":
            return who[1] == actor
        return who[0] == actor

    def was_key_of(self, actor: str, key: Optional[int]) -> bool:
        if key is None:
            return False
        rec = self.keys.get(key)
        return rec is not None and self._who_is(rec.who, actor)

    def may_sign(self, actor: str, key: Optional[int]) -> bool:
        if key is None:
            return False
        rec = self.keys.get(key)
        return rec is not None and not rec.revoked and self._who_is(rec.who, actor)


def trust_of(snap: Snapshot) -> Trust:
    keys: Dict[int, KeyRec] = {}
    poisoned = set()

    def note(kid: int, who: Tuple[str, ...], revoked: bool) -> None:
        if kid in poisoned:
            return
        prev = keys.get(kid)
        if prev is None:
            keys[kid] = KeyRec(who, revoked)
            return
        if prev.who == who:
            prev.revoked = prev.revoked or revoked
            return
        # An anchor binding wins over a later ``_actors`` row. Any other clash poisons the id.
        if prev.who[0] != "actor" and who[0] == "actor":
            return
        keys.pop(kid, None)
        poisoned.add(kid)

    def poison_unless_anchor(kid: int) -> None:
        prev = keys.get(kid)
        if prev is not None and prev.who[0] != "actor":
            return
        keys.pop(kid, None)
        poisoned.add(kid)

    anc = snap.anchor
    for kid in anc.owners:
        note(kid, ("owner",), False)
    for kid in anc.owner_revoked:
        note(kid, ("owner",), True)
    for kid in anc.maintainers:
        note(kid, ("maintainer",), False)
    for kid in anc.maintainer_revoked:
        note(kid, ("maintainer",), True)
    for kid in anc.automation:
        note(kid, ("automation",), False)
    for kid in anc.automation_revoked:
        note(kid, ("automation",), True)
    for actor in snap.actors:
        if actor.name in RESERVED or not is_code(actor.name):
            for kid in tuple(actor.keys) + tuple(actor.revoked_keys):
                poison_unless_anchor(kid)
            continue
        for kid in actor.keys:
            note(kid, ("actor", actor.name), False)
        for kid in actor.revoked_keys:
            note(kid, ("actor", actor.name), True)
    names = {rec.who[1] for rec in keys.values() if rec.who[0] == "actor"}
    return Trust(keys, names, set(ROLES))


def family_of(snap: Snapshot, actor: str) -> Optional[str]:
    if actor in RESERVED:
        return None
    for row in snap.actors:
        if row.name == actor:
            return row.family
    return None


def role_of(snap: Snapshot, actor: str) -> Optional[str]:
    for row in snap.actors:
        if row.name == actor:
            return row.role
    return None


def _dups(values: Iterable[Any]) -> bool:
    seen = set()
    for v in values:
        if v in seen:
            return True
        seen.add(v)
    return False


def structural(snap: Snapshot) -> Optional[str]:
    if _dups(c.n for c in snap.claims):
        return "duplicate-claim"
    if _dups(s.n for s in snap.seals):
        return "duplicate-seal"
    if _dups(b.n for b in snap.batches):
        return "duplicate-batch"
    if _dups(a.name for a in snap.actors):
        return "duplicate-actor"
    return None


def _zero(n: int) -> bool:
    return n == 0


def _subject_ok(subject: Tuple[Any, ...]) -> bool:
    kind = subject[0]
    if kind == "version":
        return record_key_ok(subject[1], subject[2]) and not _zero(subject[3])
    if kind == "key":
        return record_key_ok(subject[1], subject[2])
    if kind in ("claim", "batch", "change"):
        return not _zero(subject[1])
    return False


def _value_ok(value: Any, top: bool) -> bool:
    if value is None or isinstance(value, (bool, int)):
        if isinstance(value, int) and not isinstance(value, bool):
            return -2**63 <= value <= I64_MAX
        return True
    if isinstance(value, bytes):
        return len(value) <= MAX_BODY_BYTES
    if isinstance(value, str):
        return is_code(value)
    if isinstance(value, tuple):
        return top and len(value) <= MAX_BODY_LIST and all(_value_ok(v, False) for v in value)
    return False


def _body_shape(claim: Claim) -> bool:
    if claim.kind == "purge":
        return True
    fields = claim.body
    if len(fields) > MAX_BODY_FIELDS:
        return False
    prev = b""
    first = True
    for name, value in fields:
        raw = name.encode("utf-8") if isinstance(name, str) else b"\xff"
        if not is_name(name) or (not first and raw <= prev) or not _value_ok(value, True):
            return False
        prev = raw
        first = False
    return True


def _expiry(claim: Claim):
    if claim.kind != "confirm":
        return "not-confirm"
    found = [v for n, v in claim.body if n == "expires_ms"]
    if not found:
        return "never"
    v = found[0]
    if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
        return v
    return "bad"


def _confirm_shape(claim: Claim) -> bool:
    exp = _expiry(claim)
    if exp == "bad":
        return False
    if claim.kind != "confirm" or claim.actor != "automation":
        return True
    if exp == "never":
        return False
    return automation_expiry_ok(claim.first_seen_ms, exp)


def _void_shape(claim: Claim) -> bool:
    if claim.kind != "void":
        return True
    if claim.actor != "owner" or claim.subject[0] != "key" or claim.subject[1] != "void":
        return False
    key = claim.subject[2]
    if not isinstance(key, str) or ":" not in key:
        return False
    kind, digest = key.split(":", 1)
    return is_name(kind) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)


def _targets_sorted(targets: Sequence[Tuple[str, str, int]]) -> bool:
    prev = None
    for table, rid, h in targets:
        key = (table.encode("utf-8"), rid.encode("utf-8"), hid(h))
        if prev is not None and key <= prev:
            return False
        prev = key
    return True


def _purge_shape(claim: Claim) -> bool:
    if claim.kind != "purge":
        return claim.targets is None
    if claim.actor != "owner" or claim.subject[0] != "change":
        return False
    if claim.targets is None or not (1 <= len(claim.targets) <= MAX_PURGE_TARGETS):
        return False
    names = [n for n, _ in claim.body]
    if names != ["reason", "targets"]:
        return False
    reason = claim.body[0][1]
    if not reason_code(reason):
        return False
    for table, rid, h in claim.targets:
        if not record_key_ok(table, rid) or _zero(h):
            return False
    return _targets_sorted(claim.targets)


def _domain_ok(claim: Claim) -> bool:
    if _zero(claim.n) or _zero(claim.session) or _zero(claim.record_hash):
        return False
    if claim.supersedes is not None and _zero(claim.supersedes):
        return False
    if not _subject_ok(claim.subject):
        return False
    if claim.kind == "purge":
        return True
    return all(_value_ok(v, True) for _, v in claim.body)


def _points_at_retract(claim: Claim, by_id: Dict[int, Claim]) -> bool:
    if claim.supersedes is None:
        return False
    target = by_id.get(claim.supersedes)
    return target is not None and target.kind == "retract"


def _retract_shape(claim: Claim, by_id: Dict[int, Claim]) -> bool:
    if claim.subject[0] != "claim" or claim.supersedes != claim.subject[1]:
        return False
    if len(claim.body) != 1 or claim.body[0][0] != "reason" or not reason_code(claim.body[0][1]):
        return False
    target = by_id.get(claim.subject[1])
    if target is None:
        return True
    if target.kind == "purge":
        return claim.actor == "owner"
    return claim.actor == target.actor or claim.actor == "owner"


def _supersedes_shape(claim: Claim, by_id: Dict[int, Claim]) -> bool:
    if claim.kind == "retract":
        return _retract_shape(claim, by_id)
    if claim.supersedes is None:
        return True
    target = by_id.get(claim.supersedes)
    if target is None:
        return True
    return claim.kind == target.kind and claim.subject == target.subject and claim.actor == target.actor


def shape_reason(claim: Claim, by_id: Dict[int, Claim], model: str) -> Optional[str]:
    if not claim.canonical or not isinstance(claim.valid_ms, int) or claim.valid_ms < 1:
        return "malformed"
    # Harness (status.rs shape_reason): every claim needs first_seen_ms >= 1.
    if model == "harness" and (claim.first_seen_ms is None or claim.first_seen_ms < 1):
        return "malformed"
    if not is_name(claim.kind) or not is_actor(claim.actor):
        return "malformed"
    if claim.actor == "automation" and claim.kind not in ("confirm", "retract"):
        return "malformed"
    if not _domain_ok(claim) or not _body_shape(claim) or not _confirm_shape(claim):
        return "malformed"
    if not _void_shape(claim) or not _purge_shape(claim):
        return "malformed"
    if _points_at_retract(claim, by_id) or not _supersedes_shape(claim, by_id):
        return "malformed"
    return None


def _key_current(trust: Trust, sig: Sig, actor: str) -> bool:
    return sig.kind == "ok" and trust.may_sign(actor, sig.key)


def batch_actor_ok(actor: str) -> bool:
    return actor == "maintainer" or actor == "automation" or actor not in RESERVED


def batch_seal_ok(seal: Seal, trust: Trust, batches: Dict[int, Batch]) -> bool:
    """Harness ``batch_seal_ok``. Does not look at automation claim kinds."""
    if seal.scope != "batch" or seal.bad_scope or seal.chain_release or seal.seq != 0 or seal.prev is not None:
        return False
    if not batch_actor_ok(seal.actor):
        return False
    batch = batches.get(seal.root)
    if batch is None or batch.actor != seal.actor:
        return False
    return _key_current(trust, seal.sig, seal.actor)


def automation_actor_cover(snap: Snapshot, batch: Batch) -> bool:
    """True when every listed claim exists and its actor is automation.

    Kind is not checked. One foreign or missing id drops the whole seal.
    This is ``automation_owns`` in ``status.rs``.
    """
    by_id = {c.n: c for c in snap.claims}
    return all(by_id.get(cid) is not None and by_id[cid].actor == "automation" for cid in batch.claims)


def carry_seal_ok(seal: Seal, trust: Trust) -> bool:
    return (
        seal.scope == "carry"
        and not seal.bad_scope
        and not seal.chain_release
        and seal.seq == 0
        and seal.prev is None
        and seal.actor == "owner"
        and _key_current(trust, seal.sig, "owner")
    )


def carry_batch_clean(snap: Snapshot, batch: Batch) -> bool:
    if batch.claims or batch.sessions:
        return False
    by_id = {c.n: c for c in snap.claims}
    for item in batch.items:
        if item.table not in ("_claims", "_grants"):
            return False
        if item.table == "_claims":
            claim = by_id.get(item.row)
            if claim is not None and claim.kind == "purge":
                return False
    return True


def carry_item(snap: Snapshot, trust: Trust, item: Item) -> Optional[int]:
    if item.table != "_claims":
        return None
    claim = next((c for c in snap.claims if c.n == item.row), None)
    if claim is None or claim.record_hash != item.hash or claim.kind == "purge":
        return None
    if claim.sig.kind != "ok":
        return None
    if not trust.was_key_of(claim.actor, claim.sig.key):
        return None
    return claim.n


def seal_shape_ok(seal: Seal) -> bool:
    """``Seal::check`` and ``verify_sig`` for batch and carry seals."""
    if seal.sig.kind != "ok" or seal.bad_scope or seal.chain_release or seal.seq != 0 or seal.prev is not None:
        return False
    if seal.scope == "batch":
        return batch_actor_ok(seal.actor)
    if seal.scope == "carry":
        return seal.actor == "owner"
    return False


def covers(snap: Snapshot, trust: Trust, model: str = "design") -> Tuple[set, set]:
    """Batch-covered and carried claim numbers.

    Design: ``check`` -> ``verify_sig`` -> ``check_batch`` (with the
    automation rule) -> the seal key may sign now. Harness:
    ``batch_seal_ok`` plus ``automation_owns``.
    """
    if model == "harness":
        return _harness_covers(snap, trust)
    batches = snap.batch_by_root()
    claim_of = claim_of_snap(snap)
    by_id = {c.n: c for c in snap.claims}
    batch_ids: set = set()
    carry_ids: set = set()
    for seal in snap.seals:
        batch = batches.get(seal.root)
        if not seal_shape_ok(seal) or batch is None or check_batch(seal, batch, claim_of) is not None:
            continue
        if seal.scope == "batch":
            if seal.actor == "owner" or not _key_current(trust, seal.sig, seal.actor):
                continue
            for cid in batch.claims:
                claim = by_id.get(cid)
                if claim is not None and claim.actor == seal.actor:
                    batch_ids.add(cid)
        elif seal.scope == "carry":
            if not _key_current(trust, seal.sig, "owner") or not carry_batch_clean(snap, batch):
                continue
            for item in batch.items:
                cid = carry_item(snap, trust, item)
                if cid is None:
                    continue
                # A carry only stands in for a revoked key.
                if frozen_reason(by_id[cid], trust, by_id, batch_ids, set()) in (None, "key-revoked"):
                    carry_ids.add(cid)
    return batch_ids, carry_ids


def carry_standing(counts: bool, reason: Optional[str]) -> str:
    """What a carry reads from a stored gate stamp; unknown codes fail closed."""
    if counts and reason is None:
        return "counted"
    if not counts and reason == "key-revoked":
        return "key-revoked"
    return "not-carried"


def carry_grant_ok(standing: str, sigs: Sequence[dict]) -> bool:
    """A carry takes a grant whose first stamp counted and whose signatures all verify.

    The full threshold (with any second signer) was met when it first
    appeared; a carry only stands in for a key revoked since. Each sig dict
    has ``math_ok``.
    """
    return standing == "counted" and bool(sigs) and all(r.get("math_ok") for r in sigs)


def _harness_covers(snap: Snapshot, trust: Trust) -> Tuple[set, set]:
    batches = snap.batch_by_root()
    batch_ids: set = set()
    carry_ids: set = set()
    for seal in snap.seals:
        if batch_seal_ok(seal, trust, batches):
            batch = batches[seal.root]
            if seal.actor != "automation" or automation_actor_cover(snap, batch):
                by_id = {c.n: c for c in snap.claims}
                for cid in batch.claims:
                    claim = by_id.get(cid)
                    if claim is not None and claim.actor == seal.actor and seal.actor != "owner":
                        batch_ids.add(cid)
        if carry_seal_ok(seal, trust):
            batch = batches.get(seal.root)
            if batch is None or batch.actor != "owner" or not carry_batch_clean(snap, batch):
                continue
            for item in batch.items:
                cid = carry_item(snap, trust, item)
                if cid is not None:
                    carry_ids.add(cid)
    return batch_ids, carry_ids


def check_batch(seal: Seal, batch: Optional[Batch], claim_of) -> Optional[str]:
    """``Seal::check_batch`` plus the automation batch restriction.

    Returns ``bad-scope`` or None. Does not inspect key currency: that stays
    on the arithmetic layer (``batch_seal_ok`` / ``may_sign``), as in the
    current ``seal.rs`` helper. Non-automation seals ignore ``claim_of``.
    """
    if seal.scope not in ("batch", "carry"):
        return "bad-scope"
    if batch is None or batch.n != seal.root or batch.actor != seal.actor:
        return "bad-scope"
    if seal.scope == "carry" and (batch.claims or batch.sessions):
        return "bad-scope"
    if seal.actor == "automation" and seal.scope == "batch":
        if batch.items or batch.sessions:
            return "bad-scope"
        for cid in batch.claims:
            found = claim_of(cid)
            if found is None:
                return "bad-scope"
            actor, kind = found
            if actor != "automation" or kind not in ("confirm", "retract"):
                return "bad-scope"
    return None


def claim_of_snap(snap: Snapshot):
    by_id = {c.n: c for c in snap.claims}

    def claim_of(cid: int):
        claim = by_id.get(cid)
        if claim is None:
            return None
        return (claim.actor, claim.kind)

    return claim_of


def signature_reason(claim: Claim, trust: Trust, batch_ids: set, carry_ids: set) -> Optional[str]:
    batched = claim.n in batch_ids
    if claim.sig.kind == "bad":
        return "bad-signature"
    if claim.sig.kind == "ok":
        if trust.was_key_of(claim.actor, claim.sig.key) and trust.may_sign(claim.actor, claim.sig.key):
            return None
        if trust.was_key_of(claim.actor, claim.sig.key):
            if batched or claim.n in carry_ids:
                return None
            return "key-revoked"
        return "bad-signature"
    if batched:
        return None
    return "unsigned"


def frozen_reason(claim: Claim, trust: Trust, by_id, batch_ids, carry_ids, model: str = "design") -> Optional[str]:
    """Reasons 1 to 5: what a gate stamp freezes."""
    reason = shape_reason(claim, by_id, model)
    if reason:
        return reason
    if not trust.knows_actor(claim.actor):
        return "unknown-actor"
    return signature_reason(claim, trust, batch_ids, carry_ids)


def base_reason(snap: Snapshot, claim: Claim, trust: Trust, by_id, batch_ids, carry_ids, model: str) -> Optional[str]:
    reason = frozen_reason(claim, trust, by_id, batch_ids, carry_ids, model)
    if reason:
        return reason
    if claim.session in snap.reverts:
        return "session-reverted"
    return None


def _retracts(other: Claim, claim: Claim) -> bool:
    return (
        other.kind == "retract"
        and other.subject == ("claim", claim.n)
        and other.supersedes == claim.n
    )


def _corrects(other: Claim, claim: Claim) -> bool:
    return (
        other.kind != "retract"
        and other.supersedes == claim.n
        and other.kind == claim.kind
        and other.subject == claim.subject
        and other.actor == claim.actor
    )


def _expired(snap: Snapshot, claim: Claim) -> bool:
    exp = _expiry(claim)
    return isinstance(exp, int) and snap.as_of_ms >= exp


@dataclass
class Judged:
    structural: Optional[str]
    pre: Dict[int, Optional[str]]
    reason: Dict[int, Optional[str]]
    batch_covers: set
    carry_covers: set
    facts: List[dict]
    writers: Dict[Tuple[str, str], Any]
    check_batch: Dict[int, Optional[str]]
    batch_seal_ok: Dict[int, bool]


def _facts(snap: Snapshot, reason: Dict[int, Optional[str]]) -> List[dict]:
    listed: Dict[int, List[int]] = {}
    for batch in snap.batches:
        for cid in batch.claims:
            listed.setdefault(cid, []).append(batch.n)
    held = set(snap.held)
    out = []
    for claim in snap.claims:
        counts = reason.get(claim.n) is None
        # A masked or held claim is unreadable; kind stays if it was read.
        readable = claim.readable and claim.n not in held
        kind = None if claim.kind_hidden else claim.kind
        out.append({
            "n": claim.n,
            "counts": counts,
            "reason": reason.get(claim.n),
            "kind": kind,
            "readable": readable,
            "actor": claim.actor,
            "valid_ms": claim.valid_ms,
            "spec": claim.spec,
            "batches": sorted(listed.get(claim.n, [])),
            "subject_withheld": not readable,
        })
    return out


def _writers(snap: Snapshot) -> Dict[Tuple[str, str], Any]:
    reverted = set(snap.reverts)
    names: Dict[Tuple[str, str], set] = {}
    for session in snap.sessions:
        if session.n in reverted:
            continue
        for table, rid in session.touched:
            names.setdefault((table, rid), set()).add(session.actor)
    for adopt in snap.adopts:
        names.setdefault((adopt.table, adopt.rid), set()).add(adopt.to_actor)
    out: Dict[Tuple[str, str], Any] = {}
    for key, who in names.items():
        if "unattributed" in who:
            out[key] = "unknown"
            continue
        families = set()
        bad = False
        for name in who:
            fam = family_of(snap, name)
            if not fam or fam == "unattributed":
                bad = True
                break
            families.add(fam)
        out[key] = "unknown" if bad else frozenset(families)
    return out


def writers_for(snap: Snapshot, table: str, rid: str):
    """Empty family set when nobody touched the row. That is not ``unknown``."""
    return _writers(snap).get((table, rid), frozenset())


def judge(snap: Snapshot, model: str = "design", trust: Optional[Trust] = None) -> Judged:
    """Claim path of ``status.rs`` ``judge``.

    ``model="design"`` is the reference. ``model="harness"`` adds the universal
    ``first_seen_ms >= 1`` check. ``trust`` overrides the snapshot view, so a
    gate view can exclude keys added in the same step. ``suspends`` is not read.
    """
    if model not in ("design", "harness"):
        raise ValueError(model)
    fault = structural(snap)
    batches = snap.batch_by_root()
    trust = trust if trust is not None else trust_of(snap)
    claim_of = claim_of_snap(snap)
    check = {}
    seals_ok = {}
    for seal in snap.seals:
        if seal.scope in ("batch", "carry"):
            check[seal.n] = check_batch(seal, batches.get(seal.root), claim_of)
        if seal.scope == "batch":
            seals_ok[seal.n] = batch_seal_ok(seal, trust, batches)
        elif seal.scope == "carry":
            batch = batches.get(seal.root)
            seals_ok[seal.n] = carry_seal_ok(seal, trust) and batch is not None and batch.actor == "owner" and carry_batch_clean(snap, batch)
    if fault:
        return Judged(fault, {}, {}, set(), set(), [], {}, check, seals_ok)
    by_id = {c.n: c for c in snap.claims}
    batch_ids, carry_ids = covers(snap, trust, model)
    pre: Dict[int, Optional[str]] = {}
    for claim in snap.claims:
        pre[claim.n] = base_reason(snap, claim, trust, by_id, batch_ids, carry_ids, model)
    terms: Dict[int, List[Claim]] = {}
    for claim in snap.claims:
        if pre[claim.n] is None and claim.supersedes is not None:
            terms.setdefault(claim.supersedes, []).append(claim)
    reason = dict(pre)
    for claim in snap.claims:
        if reason[claim.n] is not None:
            continue
        group = terms.get(claim.n, [])
        superseded = False
        hit = None
        for other in group:
            if other.n == claim.n:
                continue
            if _retracts(other, claim):
                hit = "retracted"
                break
            if _corrects(other, claim):
                superseded = True
        if hit:
            reason[claim.n] = hit
        elif superseded:
            reason[claim.n] = "superseded"
        elif _expired(snap, claim):
            reason[claim.n] = "confirmation-expired"
    return Judged(
        None,
        pre,
        reason,
        batch_ids,
        carry_ids,
        _facts(snap, reason),
        _writers(snap),
        check,
        seals_ok,
    )


@dataclass(frozen=True)
class GateStamp:
    counts: bool
    reason: Optional[str]
    event_ms: int


# Claim kinds stamped on first arrival.
STAMPED_KINDS = ("confirm", "purge", "void", "retract")
# Object kind codes of a void subject's kind name.
OBJECT_KINDS = {"claim": 1, "grant": 2, "adopt": 3, "revert": 4, "seal": 5}


def void_object(claim: Claim) -> Optional[Tuple[int, str]]:
    """``(object kind code, hex id)`` a well-formed void names.

    A kind name outside ``OBJECT_KINDS`` is well formed and names nothing.
    """
    if claim.kind != "void" or not _void_shape(claim):
        return None
    name, digest = claim.subject[2].split(":", 1)
    code = OBJECT_KINDS.get(name)
    return None if code is None else (code, digest)


def gate_stamp(snap: Snapshot, trust: Trust, n: int, event_ms: int) -> GateStamp:
    """Reasons 1 to 5 of claim ``n`` first seen at ``event_ms`` (its first event time).

    ``trust`` is the gate view of that step. Reasons 6 to 8 are not frozen.
    """
    if not isinstance(event_ms, int) or event_ms < 1:
        raise ValueError("event_ms below 1")
    by_id = {c.n: c for c in snap.claims}
    claim = replace(by_id[n], first_seen_ms=event_ms)
    batch_ids, _ = covers(snap, trust)
    # A carry never enters a stamp; replay state records it in its own field.
    why = frozen_reason(claim, trust, by_id, batch_ids, set())
    return GateStamp(why is None, why, event_ms)


def gate_observe(book: Dict[int, GateStamp], snap: Snapshot, trust: Trust, event_ms: int) -> Dict[int, GateStamp]:
    """Stamp every confirm, purge, void, and retract the first time it appears.

    Claims already in ``book`` keep their stamp. Grants use :func:`grant_status`.
    """
    out = dict(book)
    for claim in snap.claims:
        if claim.n not in out and claim.kind in STAMPED_KINDS:
            out[claim.n] = gate_stamp(snap, trust, claim.n, event_ms)
    return out


def carry_promote(book: Dict[int, GateStamp], n: int, kind: str) -> GateStamp:
    """Owner carry is the only false-to-true flip. Purge never flips."""
    stamp = book[n]
    if kind == "purge" or stamp.counts:
        return stamp
    nxt = GateStamp(True, None, stamp.event_ms)
    book[n] = nxt
    return nxt


def _may_end(claim: Claim, target: Claim) -> bool:
    if target.kind == "retract":
        return False
    if claim.kind == "retract":
        if target.kind == "purge":
            return claim.actor == "owner"
        return claim.actor in (target.actor, "owner")
    return claim.kind == target.kind and claim.subject == target.subject and claim.actor == target.actor


def live_reason(claim: Claim, reverted: Iterable[int], ends: Sequence[Claim], as_of_ms: int) -> Optional[str]:
    """Reasons 6 to 8 when a claim is used; ``ends`` passed 1 to 5 and are checked again."""
    reverted = set(reverted)
    if claim.session in reverted:
        return "session-reverted"
    superseded = False
    for other in ends:
        if other.supersedes != claim.n or other.session in reverted or not _may_end(other, claim):
            continue
        if other.kind == "retract":
            if other.subject == ("claim", claim.n):
                return "retracted"
        else:
            superseded = True
    if superseded:
        return "superseded"
    exp = _expiry(claim)
    if isinstance(exp, int) and as_of_ms >= exp:
        return "confirmation-expired"
    return None


def grant_status(issued_by: str, sigs: Sequence[dict], need_second: bool) -> Optional[str]:
    """Signature layer of a grant. ``need_second`` is the guard's second-signer flag.

    Each sig dict has ``math_ok``, ``key``, and ``role``: the role the gate
    view currently permits for that key (``owner``, ``maintainer``,
    ``automation``, ``actor``, or None). Order: ``grant-unsigned`` (no
    signature), ``grant-bad-signature`` (any fails), ``grant-role`` (distinct
    keys of the right role short of the threshold).
    """
    if not sigs:
        return "grant-unsigned"
    if any(not row.get("math_ok") for row in sigs):
        return "grant-bad-signature"

    def keys(role: str) -> set:
        return {row.get("key") for row in sigs if row.get("role") == role}

    # A grant that needs a second signer must be issued by
    # the owner, with an owner key and a different maintainer key.
    if issued_by == "maintainer":
        ok = (not need_second) and len(keys("maintainer")) >= 1
    elif issued_by == "owner":
        owners = keys("owner")
        if not need_second:
            ok = len(owners) >= 1
        else:
            maintainers = keys("maintainer")
            ok = any(o != m for o in owners for m in maintainers)
    else:
        ok = False
    return None if ok else "grant-role"


def _releaser(hold: dict, retracts: Sequence[dict], reverted: set, may_sign_owner) -> Optional[dict]:
    good = [
        r for r in retracts
        if r["target"] == hold["purge"]
        and r["actor"] == "owner"
        and r.get("stamp") is not None
        and r["stamp"].counts
        and r["session"] not in reverted
        and r.get("signer") is not None
        and may_sign_owner(r["signer"])
    ]
    return min(good, key=lambda r: r["id"]) if good else None


def purge_step(open_holds: Sequence[dict], arrived: Sequence[dict], closed: Iterable[int],
               retracts: Sequence[dict], reverted: Iterable[int], may_sign_owner,
               state_of: Dict[int, Any]) -> dict:
    """One step of PurgeHeld.

    A hold is ``{"purge", "targets": [(table, id, hash)], "signer", "stamp"}``;
    a retraction ``{"id", "target", "actor", "signer", "session", "stamp"}``.
    ``closed`` are the purges whose hold closed before (kept by replay state); they
    are skipped, so a release never reopens. An open entry wins over the
    same purge arriving again. ``may_sign_owner(key)`` asks this step's gate
    view. ``state_of[hash]`` is ``"masked"``, ``("record", table, id)``,
    ``"other"``, or absent.
    """
    reverted = set(reverted)
    closed = set(closed)
    holds: Dict[int, dict] = {}
    for hold in list(open_holds) + list(arrived):
        if hold["purge"] not in closed:
            holds.setdefault(hold["purge"], hold)
    outcomes = []
    still_open = []
    masked_now = set()
    released = []
    for n in sorted(holds):
        hold = holds[n]
        rel = _releaser(hold, retracts, reverted, may_sign_owner)
        if rel is not None:
            row = {"purge": n, "action": "release", "by": rel["id"], "targets": [], "closed": True}
            released.append((row, hold))
            outcomes.append(row)
            continue
        if hold.get("signer") is None or not hold["stamp"].counts:
            row = {"purge": n, "action": "hold", "why": "unauthorized", "closed": False}
        elif not may_sign_owner(hold["signer"]):
            row = {"purge": n, "action": "hold", "why": "signer-revoked", "closed": False}
        else:
            effects = []
            for table, rid, h in hold["targets"]:
                st = state_of.get(h, "absent")
                if st == "masked":
                    eff = "already-masked"
                elif st == ("record", table, rid):
                    eff = "mask"
                    masked_now.add(h)
                elif st == "absent":
                    eff = "waiting"
                else:
                    eff = "target-mismatch"
                effects.append((h, eff))
            done = all(eff in ("already-masked", "mask") for _, eff in effects)
            row = {"purge": n, "action": "mask", "targets": effects, "closed": done}
        if not row["closed"]:
            still_open.append(hold)
        outcomes.append(row)
    hidden = {h for hold in still_open for _, _, h in hold["targets"]}
    for row, hold in released:
        for _, _, h in hold["targets"]:
            st = state_of.get(h, "absent")
            if st == "masked" or h in masked_now:
                eff = "stay-masked"
            elif h in hidden:
                eff = "still-held"
            elif st == "absent":
                eff = "dropped"
            else:
                eff = "visible"
            row["targets"].append((h, eff))
    return {"outcomes": outcomes, "open": still_open, "hidden": hidden}


# --- snapshot loader (vectors) ---

_DEFAULT_ANCHOR = {
    "owners": [1],
    "owner_revoked": [5],
    "maintainers": [4],
    "automation": [9],
}
_DEFAULT_ACTORS = [
    {"name": "ada", "family": "ed", "role": "reviewer", "keys": [2], "revoked": [7]},
    {"name": "bob", "family": "other", "role": "author", "keys": [6], "revoked": []},
]


def _sig(raw) -> Sig:
    if raw is None or raw == "none" or raw == ["none"]:
        return Sig("none")
    kind, key = raw[0], raw[1]
    if kind not in ("ok", "bad", "none"):
        raise ValueError(raw)
    return Sig(kind, None if kind == "none" else int(key))


def _subject(raw) -> Tuple[Any, ...]:
    kind = raw[0]
    if kind == "version":
        return ("version", raw[1], raw[2], int(raw[3]))
    if kind == "key":
        return ("key", raw[1], raw[2])
    if kind in ("claim", "batch", "change"):
        return (kind, int(raw[1]))
    raise ValueError(raw)


def _body_value(raw):
    if raw is None or isinstance(raw, (bool, int, str)):
        return raw
    if isinstance(raw, list):
        if raw and raw[0] == "bytes":
            return bytes.fromhex(raw[1])
        return tuple(_body_value(v) for v in raw)
    raise ValueError(raw)


def _claim(raw: dict) -> Claim:
    n = int(raw["n"])
    kind = raw["kind"]
    body_raw = raw.get("body", {} if kind != "confirm" else {"expires_ms": 10**12})
    targets = None
    fields = []
    if isinstance(body_raw, dict):
        if "targets" in body_raw:
            targets = tuple((t[0], t[1], int(t[2])) for t in body_raw["targets"])
        for name in sorted(body_raw, key=lambda s: s.encode("utf-8")):
            if name == "targets":
                fields.append(("targets", None))
            else:
                fields.append((name, _body_value(body_raw[name])))
    else:
        raise ValueError("body must be an object")
    if "first_seen_ms" in raw:
        first = raw["first_seen_ms"]
        first = None if first is None else int(first)
    else:
        first = 1000
    spec = raw.get("spec")
    return Claim(
        n=n,
        kind=kind,
        subject=_subject(raw.get("subject", ["version", "notes", "n1", 11])),
        actor=raw["actor"],
        valid_ms=int(raw.get("valid_ms", 1000)),
        first_seen_ms=first,
        body=tuple(fields),
        session=int(raw.get("session", 3)),
        supersedes=None if raw.get("supersedes") is None else int(raw["supersedes"]),
        sig=_sig(raw["sig"]),
        readable=bool(raw.get("readable", True)),
        kind_hidden=bool(raw.get("kind_hidden", False)),
        record_hash=int(raw.get("record_hash", n)),
        spec=None if spec is None else bytes.fromhex(spec),
        canonical=bool(raw.get("canonical", True)),
        targets=targets,
    )


def _anchor(raw: Optional[dict]) -> Anchor:
    raw = _DEFAULT_ANCHOR if raw is None else raw
    return Anchor(
        owners=tuple(raw.get("owners", ())),
        owner_revoked=tuple(raw.get("owner_revoked", ())),
        maintainers=tuple(raw.get("maintainers", ())),
        maintainer_revoked=tuple(raw.get("maintainer_revoked", ())),
        automation=tuple(raw.get("automation", ())),
        automation_revoked=tuple(raw.get("automation_revoked", ())),
    )


def _actors(raw) -> Tuple[Actor, ...]:
    raw = _DEFAULT_ACTORS if raw is None else raw
    return tuple(
        Actor(
            name=row["name"],
            family=row.get("family", ""),
            role=row.get("role", ""),
            keys=tuple(row.get("keys", ())),
            revoked_keys=tuple(row.get("revoked", ())),
        )
        for row in raw
    )


def load_snapshot(raw: dict) -> Snapshot:
    return Snapshot(
        as_of_ms=int(raw.get("as_of_ms", 5000)),
        actors=_actors(raw.get("actors")),
        anchor=_anchor(raw.get("anchor")),
        claims=tuple(_claim(c) for c in raw.get("claims", [])),
        batches=tuple(
            Batch(
                n=int(b["n"]),
                actor=b["actor"],
                claims=tuple(b.get("claims", ())),
                sessions=tuple(b.get("sessions", ())),
                items=tuple(Item(i["table"], int(i["row"]), int(i["hash"])) for i in b.get("items", ())),
            )
            for b in raw.get("batches", [])
        ),
        seals=tuple(
            Seal(
                n=int(s["n"]),
                scope=s["scope"],
                root=int(s["root"]),
                actor=s["actor"],
                seq=int(s.get("seq", 0)),
                prev=None if s.get("prev") is None else int(s["prev"]),
                chain_release=bool(s.get("chain_release", False)),
                bad_scope=bool(s.get("bad_scope", False)),
                sig=_sig(s.get("sig", ["ok", 1])),
                on_chain=bool(s.get("on_chain", False)),
            )
            for s in raw.get("seals", [])
        ),
        sessions=tuple(
            Session(int(s["n"]), s["actor"], tuple(tuple(t) for t in s.get("touched", ())))
            for s in raw.get("sessions", [])
        ),
        reverts=tuple(raw.get("reverts", ())),
        adopts=tuple(Adopt(a["table"], a["id"], a["to"]) for a in raw.get("adopts", [])),
        suspends=tuple(raw.get("suspends", ())),
        held=tuple(raw.get("held", ())),
    )
