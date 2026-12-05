"""Independent VTB1 trust-bundle reference implementation.

Notes:
- Framing and writer error codes in JSON test vectors are internal test labels,
  not wire-protocol codes.
- The built-in first-seal exemption applies only to a device's local stored path;
  a full VTB1 bundle fetched over the network does not exempt its first seal.
- Readers do not re-judge a prior voided suffix; floor.release compares ids
  element by element. Only when position_status returns Voided on the stored
  path does the release floor step back to last_good before re-verifying; the
  anchor floor never steps back.
- Writers take their floor solely from reopening and verifying the previously
  published VTB1 bundle; when none exists, every compromise revocation is new.
"""

from dataclasses import dataclass
import re
import struct

import cretula_ref as ce
import ed25519_ref
import names
import rsa_sshsig_ref as rsa


MAX_FILE = 16 * 1024 * 1024
MAX_ANCHOR = 32 * 1024
MAX_SEAL = 4 * 1024
HEADER = struct.Struct("<4sHHII")
U32 = struct.Struct("<I")
ROLES = ("owner", "maintainer", "release", "automation")
KEY_FIELDS = tuple(role + "_keys" for role in ROLES)
ANCHOR_FIELDS = ("seq", "prev", *KEY_FIELDS, "revoked", "release_floor", "withdrawn", "sigs")
SEAL_FIELDS = ("scope", "root", "state", "chain", "prev", "seq", "actor", "time_ms",
               "alg", "public_key", "signature")
RSA_PREFIX = bytes.fromhex("000000077373682d727361000000030100010000020100")
ACTOR = re.compile(r"[a-z0-9._:-]{1,64}", re.ASCII)


class TrustError(ValueError):
    """The first rejected check, identified by its reference reason code."""


def _require(ok, reason):
    if not ok:
        raise TrustError(reason)


def _crc_entry(value):
    for _ in range(8):
        value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
    return value


_CRC_TABLE = tuple(map(_crc_entry, range(256)))


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc = (crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]
    return crc ^ 0xFFFFFFFF


def _records(data, counts, end):
    pos = HEADER.size
    remaining = sum(counts)
    for count, limit, reason in zip(counts, (MAX_ANCHOR, MAX_SEAL), ("anchor-size", "seal-size")):
        for _ in range(count):
            remaining -= 1
            _require(pos + U32.size <= end, "frame-truncated")
            (size,) = U32.unpack_from(data, pos)
            pos += U32.size
            _require(0 < size <= limit, reason)
            _require(size + remaining * (U32.size + 1) <= end - pos, "frame-truncated")
            yield pos, pos + size
            pos += size
    _require(pos == end, "frame-tail")


def _map(value, fields, reason):
    _require(isinstance(value, ce.Map), reason)
    _require(tuple(key for key, _ in value.entries) == fields, reason)
    return dict(value.entries)


def _canonical_map(raw, fields, reason):
    try:
        value, end = ce.ce_decode(raw)
        _require(end == len(raw) and ce.ce_encode(value) == raw, reason)
    except (ce.CretulaError, UnicodeError) as error:
        raise TrustError(reason) from error
    return _map(value, fields, reason)


def _items(value, reason):
    _require(isinstance(value, ce.List), reason)
    return value.items


def _bytes(value, reason):
    _require(isinstance(value, ce.Bytes), reason)
    return value.data


def _hash(value, reason):
    data = _bytes(value, reason)
    _require(len(data) == 32 and any(data), reason)
    return data


def _optional_hash(value, reason):
    return None if value is ce.NULL else _hash(value, reason)


def _int(value, minimum, reason):
    _require(isinstance(value, ce.Int) and value.value >= minimum, reason)
    return value.value


def _text(value, reason):
    _require(isinstance(value, ce.Str), reason)
    return value.text


def _point(value, reason):
    items = _items(value, reason)
    _require(len(items) == 2, reason)
    return _int(items[0], 1, reason), _hash(items[1], reason)


def _algorithm(key):
    if len(key) == 32 and any(key):
        return "sshsig-ed25519"
    if len(key) == 535 and key.startswith(RSA_PREFIX) and key[23] & 128 and key[-1] & 1:
        return "sshsig-rsa-sha2-512"
    return None


def _key(value, reason):
    key = _bytes(value, reason)
    _require(_algorithm(key) is not None, reason)
    return key


def _signature(value, key, reason):
    sig = _bytes(value, reason)
    _require(len(sig) == (64 if len(key) == 32 else 512), reason)
    return sig


def _verify_signature(key, message, sig):
    signed = rsa.signed_message(names.NS, message)
    if len(key) == 32:
        return ed25519_ref.verify(key, signed, sig)
    return rsa.verify_pkcs1_v15_sha512(key[23:], signed, sig) is None


def _ordered(items):
    return all(a < b for a, b in zip(items, items[1:]))


def _signing_message(domain, fields):
    return domain + ce.ce_encode(ce.Map(tuple(fields.items())[:-1]))


@dataclass(frozen=True)
class Anchor:
    raw: bytes
    id: bytes
    seq: int
    prev: bytes
    keys: tuple
    revoked: tuple
    floor: int
    withdrawn: tuple
    sigs: tuple
    message: bytes


@dataclass(frozen=True)
class Seal:
    raw: bytes
    id: bytes
    seq: int
    prev: bytes
    root: bytes
    key: bytes
    signature: bytes
    message: bytes


class _FloorMint:
    pass


_MINT = _FloorMint()


class Floor:
    """Anchor and release floor from a verified bundle. Numbers are refused."""

    __slots__ = ("anchor", "release", "_mint")

    def __init__(self, anchor, release, mint):
        if mint is not _MINT:
            raise TrustError("publish-floor-hand-filled")
        self.anchor = anchor
        self.release = release

    def without_release(self):
        return Floor(self.anchor, None, _MINT)


@dataclass(frozen=True)
class Bundle:
    anchors: tuple
    seals: tuple

    @property
    def highest_anchor(self):
        last = self.anchors[-1]
        return last.seq, last.id

    def floor(self):
        """What this verified file ships: its anchor head and release head."""
        tip = self.seals[-1] if self.seals else None
        release = None if tip is None else (tip.seq, tip.id)
        return Floor(self.highest_anchor, release, _MINT)


def _decode_anchor(raw):
    reason = "anchor-malformed"
    fields = _canonical_map(raw, ANCHOR_FIELDS, reason)
    seq = _int(fields["seq"], 0, reason)
    prev = _optional_hash(fields["prev"], reason)
    groups = tuple(tuple(_key(k, reason) for k in _items(fields[name], reason))
                   for name in KEY_FIELDS)
    for keys, minimum, maximum in zip(groups, (1, 0, 0, 0), (2, 4, 4, 2)):
        _require(minimum <= len(keys) <= maximum and _ordered(keys), reason)
    _require(all(len(key) == 32 for key in groups[3]), reason)
    active = tuple(key for keys in groups for key in keys)
    _require(len(set(active)) == len(active), reason)

    revoked = []
    seen = set(active)
    for value in _items(fields["revoked"], reason):
        entry = _map(value, ("key", "role", "kind", "cut"), reason)
        key = _key(entry["key"], reason)
        role = _text(entry["role"], reason)
        kind = _text(entry["kind"], reason)
        cut = None if entry["cut"] is ce.NULL else _point(entry["cut"], reason)
        _require(key not in seen and role in ROLES and kind in ("retired", "compromised"), reason)
        _require(role == "release" or cut is None, reason)
        _require(role != "automation" or len(key) == 32, reason)
        seen.add(key)
        revoked.append((key, role, kind, cut))

    floor = _int(fields["release_floor"], 0, reason)
    withdrawn = tuple(_point(v, reason) for v in _items(fields["withdrawn"], reason))
    _require(len(withdrawn) <= 64 and _ordered(withdrawn), reason)
    _require(all(point[0] >= floor for point in withdrawn), reason)

    sigs = []
    for value in _items(fields["sigs"], reason):
        sig = _map(value, ("key", "sig"), reason)
        key = _key(sig["key"], reason)
        sigs.append((key, _signature(sig["sig"], key, reason)))
    _require(_ordered([key for key, _ in sigs]), reason)
    return Anchor(raw, ce.sha256(names.DOM_ANCHOR_ID + raw), seq, prev, groups, tuple(revoked),
                  floor, withdrawn, tuple(sigs), _signing_message(names.DOM_ANCHOR, fields))


def _decode_release(raw):
    reason = "seal-malformed"
    fields = _canonical_map(raw, SEAL_FIELDS, reason)
    scope = _text(fields["scope"], reason)
    chain = _text(fields["chain"], reason)
    actor = _text(fields["actor"], reason)
    _require(scope == "release" and chain == "release" and fields["state"] is ce.NULL,
             "release-not-release")
    root = _hash(fields["root"], reason)
    _int(fields["time_ms"], 1, reason)
    seq = _int(fields["seq"], 1, "release-seq")
    prev = _optional_hash(fields["prev"], reason)
    key = _key(fields["public_key"], reason)
    _require(_text(fields["alg"], reason) == _algorithm(key), reason)
    _require(ACTOR.fullmatch(actor) and actor != "unattributed", reason)
    _require(len(key) == 32 or actor in ROLES[:3], "release-not-release")
    sig = _signature(fields["signature"], key, reason)
    return Seal(raw, ce.sha256(names.DOM_SEAL_ID + raw), seq, prev, root, key, sig,
                _signing_message(names.DOM_SEAL, fields))


def _verify_anchors(anchors, genesis, highest):
    ever = {}
    previous = None
    for index, anchor in enumerate(anchors):
        _require(anchor.seq == index, "anchor-seq")
        _require(anchor.prev == (previous.id if previous else None), "anchor-prev")
        owners = set(anchor.keys[0])
        signers = {key for key, _ in anchor.sigs}
        if previous is None:
            _require(anchor.id == genesis, "anchor-genesis")
            _require(signers == owners, "anchor-signers")
        else:
            old_owners = set(previous.keys[0])
            _require(len(signers & old_owners) == 1 and signers - old_owners == owners - old_owners,
                     "anchor-signers")
        for key, sig in anchor.sigs:
            _require(_verify_signature(key, anchor.message, sig), "anchor-bad-signature")
        if previous:
            _require(set(previous.revoked) <= set(anchor.revoked), "anchor-revoked-shrunk")
            _require(anchor.floor >= previous.floor, "anchor-floor-lowered")
            new_withdrawn = set(anchor.withdrawn)
            _require(all(seq < anchor.floor or (seq, sid) in new_withdrawn
                         for seq, sid in previous.withdrawn), "anchor-withdrawn-shrunk")
        roles = [(key, role) for role, keys in zip(ROLES, anchor.keys) for key in keys]
        roles.extend((key, role) for key, role, _, _ in anchor.revoked)
        for key, role in roles:
            _require(ever.setdefault(key, role) == role, "anchor-key-reused")
        previous = anchor

    if highest is not None:
        _verify_highest(anchors, highest)
    return ever


def _release_policy(anchor):
    revoked = {key: (kind, cut) for key, role, kind, cut in anchor.revoked if role == "release"}
    cuts = {}
    for _, cut in revoked.values():
        if cut is not None:
            seq, sid = cut
            cuts.setdefault(seq, set()).add(sid)
    return revoked, cuts


def _check_position(seal, ever, revoked, cuts):
    _require(ever.get(seal.key) == "release", "release-not-release-key")
    if seal.key in revoked:
        _, cut = revoked[seal.key]
        _require(cut is not None and seal.seq <= cut[0], "release-past-cut")
    if seal.seq in cuts:
        _require(cuts[seal.seq] == {seal.id}, "release-cut-mismatch")


def _is_pin(seal, revoked, cuts):
    return revoked.get(seal.key, (None, None))[0] != "compromised" or seal.seq in cuts


def _withdrawn_fork(anchor, cuts, chain):
    """Whether the chain forks at a seq the newest anchor withdraws (A-3).

    A withdrawal names (seq, seal_id): the chain's seal at that seq must be
    one the list names, or a second seal there (the same body signed again)
    would pass where the first is refused. A withdrawal is not pinned when
    any cut sits below its seq; that exemption is the 0.2 rule (Mythos final
    A, FA-1, to be narrowed in 0.3).
    """
    listed = set(anchor.withdrawn)
    for seq, _ in anchor.withdrawn:
        if any(cut < seq for cut in cuts):
            continue
        if seq <= len(chain) and (seq, chain[seq - 1].id) not in listed:
            return True
    return False


def _require_release_floor(seals, release):
    """floor.release is one cell: the same seal id, or behind if the chain is shorter."""
    seq, sid = release
    if seq < 1 or seq > len(seals):
        _require(False, "release-behind")
    _require(seals[seq - 1].id == sid, "release-mismatch")


def decode(data, genesis, *, highest_anchor=None, floor=None):
    """Validate a full trust file from a pinned genesis and optional accepted floor.

    A trust-only revision may leave the latest historical release withdrawn or
    signed by a removed key. Use check_endpoint when admitting a specific pack.
    The floor's release cell is compared by id. This does not re-judge a
    previous file's voided suffix.
    """
    _require(len(data) <= MAX_FILE, "file-size")
    _require(len(data) >= HEADER.size + U32.size, "frame-truncated")
    magic, version, reserved, anchors, seals = HEADER.unpack_from(data)
    _require((magic, version, reserved) == (b"VTB1", 1, 0), "frame-header")
    _require(anchors > 0, "anchor-empty")
    end = len(data) - U32.size
    _require((anchors + seals) * (U32.size + 1) <= end - HEADER.size, "frame-count")
    counts = (anchors, seals)
    for _ in _records(data, counts, end):
        pass
    _require(crc32c(memoryview(data)[:end]) == U32.unpack_from(data, end)[0], "frame-crc")

    if floor is not None and not isinstance(floor, Floor):
        _require(False, "publish-floor-hand-filled")
    if floor is not None and highest_anchor is None:
        highest_anchor = floor.anchor
    records = iter(_records(data, counts, end))
    anchor_chain = tuple(_decode_anchor(data[start:stop])
                         for start, stop in (next(records) for _ in range(anchors)))
    ever = _verify_anchors(anchor_chain, genesis, highest_anchor)
    revoked, cuts = _release_policy(anchor_chain[-1])
    release_chain = []
    prev = None
    for start, stop in records:
        seal = _decode_release(data[start:stop])
        _require(seal.seq == len(release_chain) + 1, "release-seq")
        _require(seal.prev == prev, "release-prev")
        # A seal by a key the anchors never named as a release key is refused
        # before its signature is checked (ATK-2): no signature check each.
        _require(ever.get(seal.key) == "release", "release-not-release-key")
        _require(_verify_signature(seal.key, seal.message, seal.signature), "release-bad-signature")
        _check_position(seal, ever, revoked, cuts)
        release_chain.append(seal)
        prev = seal.id
    if release_chain:
        _require(_is_pin(release_chain[-1], revoked, cuts), "release-unpinned")
    _require(not _withdrawn_fork(anchor_chain[-1], cuts, release_chain), "release-withdrawn-mismatch")
    if floor is not None and floor.release is not None:
        _require_release_floor(release_chain, floor.release)
    return Bundle(anchor_chain, tuple(release_chain))


def _verify_highest(anchors, highest):
    seq, expected = highest
    _require(0 <= seq < len(anchors), "anchor-behind")
    _require(anchors[seq].id == expected, "anchor-mismatch")


def check_endpoint(bundle, seal_ce, *, after=0):
    """Check exact CE and eligibility after the accepted or recovered sequence."""
    _require(0 < len(seal_ce) <= MAX_SEAL, "seal-size")
    seal = _decode_release(seal_ce)
    _require(seal.seq <= len(bundle.seals) and bundle.seals[seal.seq - 1].raw == seal_ce,
             "release-seal-mismatch")
    _require(seal.seq > after, "release-behind")
    latest = bundle.anchors[-1]
    _require(seal.key in latest.keys[2], "release-endpoint-key")
    _require(seal.seq >= latest.floor and (seal.seq, seal.id) not in latest.withdrawn,
             "release-withdrawn")
    # A withdrawal names one seal; the same body signed again under another
    # seq is the same withdrawn release (A-3).
    _require(not any(item.root == seal.root and (item.seq, item.id) in latest.withdrawn
                     for item in bundle.seals), "release-withdrawn")
    return seal


def position_status(bundle, path):
    """Re-judge a stored device path under the bundle's newest anchor.

    The first cell is the built-in pin. A network trust file does not get
    that exemption (see `_is_pin`). Returns ("valid", None) or
    ("voided", last_good). last_good is (seq, seal_id) or None, and it is
    never taken from the new file's own claim.
    """
    latest = bundle.anchors[-1]
    ever = {}
    for anchor in bundle.anchors:
        roles = [(key, role) for role, keys in zip(ROLES, anchor.keys) for key in keys]
        roles.extend((key, role) for key, role, _, _ in anchor.revoked)
        for key, role in roles:
            ever.setdefault(key, role)
    revoked, cuts = _release_policy(latest)

    def standing_ok(seal):
        if ever.get(seal.key) != "release":
            return False
        if seal.key in revoked:
            _, cut = revoked[seal.key]
            if cut is None or seal.seq > cut[0]:
                return False
        if seal.seq in cuts and cuts[seal.seq] != {seal.id}:
            return False
        return True

    for index, seal in enumerate(path):
        if index and seal.seq != path[index - 1].seq + 1:
            _require(False, "release-path-broken")
    clean = next((index for index, seal in enumerate(path) if not standing_ok(seal)), len(path))
    prefix = path[:clean]

    def compromised(seal):
        return revoked.get(seal.key, (None, None))[0] == "compromised"

    vouched = [False] * len(prefix)
    later = False
    for index in range(len(prefix) - 1, -1, -1):
        vouched[index] = later
        later = later or not compromised(prefix[index])

    def cut_reached(seq):
        return any(cseq >= seq and any(item.seq == cseq and item.id in ids for item in prefix)
                   for cseq, ids in cuts.items())

    good = None
    for index, seal in enumerate(prefix):
        if compromised(seal) and not (index == 0 or vouched[index] or cut_reached(seal.seq)):
            return "voided", good
        good = (seal.seq, seal.id)
    if clean < len(path):
        return "voided", good
    return "valid", None


def lower_release_floor(new_wire, stored, genesis):
    """Retreat only the release floor, and only to position_status's last_good.

    The anchor floor never retreats. Valid, ReleaseMismatch alone, and
    ReleaseBehind alone do not retreat.
    """
    _require(isinstance(stored, Bundle), "publish-floor-hand-filled")
    accepted = stored.floor()
    opened = decode(new_wire, genesis, floor=accepted.without_release())
    status, last_good = position_status(opened, stored.seals)
    _require(status == "voided", "floor-not-lowered")
    return Floor(accepted.anchor, last_good, _MINT)


def encode(anchors, seals, genesis, *, previous=None):
    """Write a verified publication from canonical Anchor/Seal CE byte strings.

    `previous` is the last VTB1 this publisher actually emitted, or None for
    a first publication. It is reopened and verified; its floor() is the only
    lower bound. A hand-filled number or object is refused. With no previous
    file, every compromised revocation counts as new.
    """
    if previous is not None and not isinstance(previous, (bytes, bytearray, memoryview)):
        _require(False, "publish-floor-hand-filled")
    published = None if previous is None else decode(bytes(previous), genesis).floor()
    _require((len(anchors) + len(seals)) * (U32.size + 1) + HEADER.size + U32.size <= MAX_FILE,
             "file-size")
    data = bytearray(HEADER.pack(b"VTB1", 1, 0, len(anchors), len(seals)))
    for group, limit, reason in ((anchors, MAX_ANCHOR, "anchor-size"),
                                 (seals, MAX_SEAL, "seal-size")):
        for raw in group:
            _require(0 < len(raw) <= limit, reason)
            _require(len(data) + U32.size + len(raw) + U32.size <= MAX_FILE, "file-size")
            data.extend(U32.pack(len(raw)))
            data.extend(raw)
    data.extend(U32.pack(crc32c(data)))
    wire = bytes(data)
    bundle = decode(wire, genesis, floor=published)
    latest = bundle.anchors[-1]
    known = set(bundle.anchors[published.anchor[0]].revoked) if published is not None else set()
    added = set(latest.revoked) - known
    if any(role == "release" and kind == "compromised" for _, role, kind, _ in added):
        _require(bundle.seals and bundle.seals[-1].key in latest.keys[2], "publish-compromised")
        check_endpoint(bundle, bundle.seals[-1].raw)
    return wire

