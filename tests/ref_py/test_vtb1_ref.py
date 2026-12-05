"""Run the golden vectors, or regenerate with --generate using public test seeds."""

import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

import cretula_ref as ce
import e4_evidence_ref as e4
import names
import vtb1_ref as V


VECTORS = Path(__file__).with_name("vtb1_vectors.json")


def _crc(payload):
    """Slow, bitwise fixture CRC, independent of the reference lookup table."""
    value = 0xFFFFFFFF
    for byte in payload:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
    return struct.pack("<I", value ^ 0xFFFFFFFF)


def _frame(anchors, seals):
    body = b"VTB1\x01\x00\x00\x00" + struct.pack("<II", len(anchors), len(seals))
    body += b"".join(struct.pack("<I", len(item)) + item for item in (*anchors, *seals))
    return body + _crc(body)


def _change_fields(raw, *changes):
    fields, _ = ce.ce_decode(raw)
    updates = dict(changes)
    return ce.ce_encode(ce.Map([(key, updates.get(key, value)) for key, value in fields.entries]))


def _id(domain, raw):
    return ce.sha256(domain + raw)


def _generate():
    owner, old, new, outsider = [e4.seed(n) for n in (110, 111, 112, 113)]
    opk, apk, bpk = [e4.public(s) for s in (owner, old, new)]

    def anchor(seq, prev, releases=(apk,), *, owners=(opk,), maints=(), revoked=(),
               floor=0, withdrawn=(), signers=(owner,)):
        fields = e4.anchor_body(seq, prev, owners, maints, releases, (), revoked, floor, withdrawn)
        message = names.DOM_ANCHOR + e4.ce(e4.M(fields))
        sigs = sorted((e4.public(s), e4.sshsig_sign(s, message)) for s in signers)
        return e4.ce(e4.M(fields + [("sigs", [e4.M([("key", key), ("sig", sig)])
                                             for key, sig in sigs])]))

    def seal(seq, prev, signer=old, *, root=b"R" * 32, scope="release", actor="release",
             time_ms=1):
        chain = "release" if scope == "release" else ""
        fields = e4.seal_fields(scope, root, None, chain, prev, seq, actor, time_ms, e4.public(signer))
        message = names.DOM_SEAL + e4.ce(e4.M(fields))
        sig = e4.sshsig_sign(signer, message)
        return e4.ce(e4.M(fields + [("signature", sig)]))

    def anchor_id(raw):
        return _id(names.DOM_ANCHOR_ID, raw)

    def seal_id(raw):
        return _id(names.DOM_SEAL_ID, raw)

    a0 = anchor(0, None)
    genesis = anchor_id(a0)
    r1 = seal(1, None)
    s1 = seal_id(r1)
    r2 = seal(2, s1)
    s2 = seal_id(r2)
    r3 = seal(3, s2)
    bogus2 = seal(2, s1, root=b"F" * 32)
    rotation = anchor(1, genesis, (bpk,))
    compromise = (apk, "release", "compromised", [2, s2])
    retired = (apk, "release", "retired", [2, s2])
    a1 = anchor(1, genesis, (bpk,), revoked=[compromise])
    a1r = anchor(1, genesis, (bpk,), revoked=[retired])
    without_tip = anchor(1, genesis, (), floor=3)
    tighten = anchor(1, genesis, floor=2, withdrawn=[(2, s2)])
    r3new = seal(3, s2, new)
    a2 = anchor(2, anchor_id(a1), (), floor=4, revoked=[compromise])
    original = _frame([a0], [r1, r2])
    rotated = _frame([a0, a1], [r1, r2, r3new])
    vectors = []

    def add(name, wire, *, error=None, operation="decode", previous=None, highest=None,
            endpoint=None, after=0, suffix_zeros=0, release_floor_seq=None):
        row = dict(name=name, operation=operation, wire_hex=wire.hex(), expect=error or "ok")
        if previous is not None:
            row["previous_hex"] = previous.hex()
        if highest is not None:
            row["highest_anchor"] = [highest[0], highest[1].hex()]
        if endpoint is not None:
            row["endpoint_hex"] = endpoint.hex()
        if after:
            row["after"] = after
        if suffix_zeros:
            row["suffix_zeros"] = suffix_zeros
        if release_floor_seq is not None:
            row["release_floor_seq"] = release_floor_seq
        vectors.append(row)

    def bundle(name, anchors, seals=(), **kwargs):
        add(name, _frame(anchors, seals), **kwargs)

    bundle("genesis_only", [a0], operation="encode")
    add("normal_history", original)
    add("same_ce_in_vtb1_vtrl_pack_state", original, operation="endpoint", endpoint=r2)
    bundle("staged_release_key", [a0, rotation], [r1, r2], operation="encode", previous=original)
    bundle("owner_only_tightening", [a0, tighten], [r1, r2], operation="encode", previous=original)
    bundle("drop_withdrawals_below_new_floor",
           [a0, tighten, anchor(2, anchor_id(tighten), floor=3)], [r1, r2], operation="encode")
    bundle("retired_without_new_seal", [a0, a1r], [r1, r2], operation="encode", previous=original)
    bundle("anchor_only_without_releases", [a0, without_tip], operation="encode")
    add("compromised_with_live_replacement", rotated, operation="encode", previous=original)
    add("compromised_reader_acceptance", rotated, operation="endpoint", endpoint=r3new)
    recovery = _frame([a0], [r1, bogus2])
    add("replace_voided_fork_with_pinned_history", rotated, previous=recovery,
        error="release-mismatch")
    add("lower_floor_then_accept_voided_fork", rotated, previous=recovery,
        operation="lower-then-accept", release_floor_seq=1)
    add("valid_fork_does_not_lower", recovery, previous=original,
        operation="lower-then-accept", error="floor-not-lowered")
    add("shorter_history_does_not_lower", _frame([a0], [r1]), previous=original,
        operation="lower-then-accept", error="floor-not-lowered")
    bundle("later_tightening_after_rotation", [a0, a1, a2], [r1, r2, r3new],
           operation="encode", previous=rotated)
    bundle("new_owner_proves_possession",
           [a0, anchor(1, genesis, owners=(opk, bpk), signers=(owner, new))])

    add("file_limit_plus_one", b"", suffix_zeros=V.MAX_FILE + 1, error="file-size")
    add("short_header", b"VTB1", error="frame-truncated")
    for offset, value, label in ((0, 0, "magic"), (4, 2, "version"), (6, 1, "reserved")):
        body = bytearray(original[:-4])
        body[offset] = value
        add("invalid_" + label, bytes(body) + _crc(body), error="frame-header")
    bundle("missing_genesis", [], error="anchor-empty")
    for offset, label in ((8, "anchor"), (12, "seal")):
        body = bytearray(original[:-4])
        struct.pack_into("<I", body, offset, 0xFFFFFFFF)
        add(label + "_count_exceeds_remaining", bytes(body) + _crc(body), error="frame-count")
    body = bytearray(original[:-4])
    struct.pack_into("<I", body, 16, len(body))
    add("length_crosses_crc_boundary", bytes(body) + _crc(body), error="frame-truncated")
    add("crc_corruption", original[:-1] + bytes([original[-1] ^ 1]), error="frame-crc")
    body = original[:-4] + b"\x00"
    add("trailing_byte_even_with_correct_crc", body + _crc(body), error="frame-tail")
    bundle("empty_anchor_record", [b""], [r1], error="anchor-size")
    bundle("anchor_32k_plus_one", [b"x" * (V.MAX_ANCHOR + 1)], error="anchor-size")
    body = _frame([a0], [b""])[:-4] + b"\x00"
    add("empty_seal_record", body + _crc(body), error="seal-size")
    bundle("seal_4k_plus_one", [a0], [b"x" * (V.MAX_SEAL + 1)], error="seal-size")
    bundle("seal_4k_reaches_ce_check", [a0], [b"x" * V.MAX_SEAL], error="seal-malformed")
    bundle("anchor_ce_trailing_value", [a0 + b"\x00"], error="anchor-malformed")
    bundle("wrong_genesis", [anchor(0, None, (bpk,))], error="anchor-genesis")
    bundle("anchor_seq_gap", [a0, anchor(2, genesis)], error="anchor-seq")
    bundle("anchor_prev_wrong", [a0, anchor(1, b"X" * 32)], error="anchor-prev")
    bundle("new_owner_missing_signature", [a0, anchor(1, genesis, owners=(opk, bpk))],
           error="anchor-signers")
    corrupt = _change_fields(rotation, ("sigs", ce.List([
        ce.Map([("key", ce.Bytes(opk)), ("sig", ce.Bytes(bytes(64)))])])))
    bundle("anchor_bad_sig_good_crc", [a0, corrupt], error="anchor-bad-signature")
    bundle("revocation_removed", [a0, a1, anchor(2, anchor_id(a1), (bpk,))],
           error="anchor-revoked-shrunk")
    bundle("floor_lowered", [a0, tighten, anchor(2, anchor_id(tighten), floor=1)],
           error="anchor-floor-lowered")
    bundle("withdrawal_removed", [a0, tighten, anchor(2, anchor_id(tighten), floor=2)],
           error="anchor-withdrawn-shrunk")
    bundle("release_key_reused_as_maintainer", [a0, anchor(1, genesis, (), maints=(apk,))],
           error="anchor-key-reused")
    add("shorter_anchor_chain", original, highest=(1, anchor_id(a1)), error="anchor-behind")
    bundle("forked_anchor_chain", [a0, a1r], [r1, r2], highest=(1, anchor_id(a1)),
           error="anchor-mismatch")
    bundle("seal_ce_trailing_value", [a0], [r1 + b"\x00"], error="seal-malformed")
    bundle("seal_nonminimal_leb", [a0], [r1[:1] + b"\x8b\x00" + r1[2:]], error="seal-malformed")
    fields, _ = ce.ce_decode(r1)
    nonce_record = ce.Record("_seals", s1.hex(), [
        ce.Field(key, bytes([i]) * 16, value) for i, (key, value) in enumerate(fields.entries)
    ]).encode()
    bundle("nonce_bearing_seal", [a0], [nonce_record], error="seal-malformed")
    bundle("release_time_zero", [a0], [seal(1, None, time_ms=0)], error="seal-malformed")
    bundle("nonrelease_in_release_chain", [a0], [seal(0, None, scope="batch")],
           error="release-not-release")
    bundle("release_gap", [a0], [r1, r3], error="release-seq")
    bundle("release_wrong_prev", [a0], [r1, seal(2, b"X" * 32)], error="release-prev")
    bundle("release_bad_sig_good_crc", [a0],
           [_change_fields(r1, ("signature", ce.Bytes(bytes(64))))], error="release-bad-signature")
    bundle("release_signed_by_unknown_key", [a0], [seal(1, None, outsider)],
           error="release-not-release-key")
    bundle("release_past_cut", [a0, a1], [r1, r2, r3], error="release-past-cut")
    bundle("release_wrong_cut_id", [a0, a1], [r1, bogus2], error="release-cut-mismatch")
    bundle("compromised_prefix_with_no_pin", [a0, a1], [r1], error="release-unpinned")
    bundle("release_rollback", [a0], [r1], previous=original, error="release-behind")
    add("release_fork_from_accepted_history", recovery, previous=original, error="release-mismatch")
    add("different_valid_ce_at_same_position", original, operation="endpoint", endpoint=bogus2,
        error="release-seal-mismatch")
    add("endpoint_downgrade_despite_fresh_file", original, operation="endpoint",
        endpoint=r1, after=2, error="release-behind")
    bundle("endpoint_used_retired_key", [a0, a1r], [r1, r2], operation="endpoint", endpoint=r2,
           error="release-endpoint-key")
    bundle("endpoint_withdrawn_by_list", [a0, tighten], [r1, r2], operation="endpoint", endpoint=r2,
           error="release-withdrawn")
    bundle("endpoint_withdrawn_by_floor", [a0, tighten], [r1, r2], operation="endpoint", endpoint=r1,
           error="release-withdrawn")
    bundle("cannot_publish_compromise_without_new_seal", [a0, a1], [r1, r2],
           operation="encode", previous=original, error="publish-compromised")
    bundle("cannot_publish_compromise_without_any_seal", [a0, a1],
           operation="encode", error="publish-compromised")

    # The 0.2 rules of the Rust reader (Mythos final A, FA-3).
    # ATK-2: a stranger key's seal is refused before its signature is checked.
    bundle("release_by_unknown_key_signature_not_checked", [a0],
           [_change_fields(seal(1, None, outsider), ("signature", ce.Bytes(bytes(64))))],
           error="release-not-release-key")
    # A-3: a withdrawal pins its seq; the same body signed again is withdrawn too.
    withdraw2 = anchor(1, genesis, withdrawn=[(2, s2)])
    bundle("twin_of_withdrawn_release_forks_the_chain", [a0, withdraw2],
           [r1, seal(2, s1, time_ms=2)], error="release-withdrawn-mismatch")
    bundle("withdrawn_body_signed_again_later", [a0, withdraw2], [r1, r2, r3],
           operation="endpoint", endpoint=r3, error="release-withdrawn")
    # FA-1: with a cut below the withdrawn seq the pin is not applied (0.2).
    retire1 = (apk, "release", "retired", [1, s1])
    rotate1 = anchor(1, genesis, (bpk,), revoked=[retire1])
    b2 = seal(2, s1, new)
    withdraw_b2 = anchor(2, anchor_id(rotate1), (bpk,), revoked=[retire1],
                         withdrawn=[(2, seal_id(b2))])
    bundle("withdrawn_twin_past_a_lower_cut_is_left_to_the_cut_rules",
           [a0, rotate1, withdraw_b2], [r1, seal(2, s1, new, time_ms=2)])
    return {"genesis_hex": genesis.hex(), "cases": vectors}


def _parts(wire):
    """Split a framing fixture for an encode test without using the implementation."""
    anchors, seals = struct.unpack_from("<II", wire, 8)
    parts = []
    pos = 16
    for _ in range(anchors + seals):
        size = int.from_bytes(wire[pos:pos + 4], "little")
        pos += 4
        parts.append(wire[pos:pos + size])
        pos += size
    return parts[:anchors], parts[anchors:]


def _vector(case, genesis):
    wire = bytes.fromhex(case["wire_hex"]) + b"\x00" * case.get("suffix_zeros", 0)
    previous_wire = bytes.fromhex(case["previous_hex"]) if "previous_hex" in case else None
    highest = None
    if "highest_anchor" in case:
        seq, digest = case["highest_anchor"]
        highest = seq, bytes.fromhex(digest)

    if case["operation"] == "encode":
        return V.encode(*_parts(wire), genesis, previous=previous_wire)
    if case["operation"] == "lower-then-accept":
        stored = V.decode(previous_wire, genesis)
        try:
            V.decode(wire, genesis, floor=stored.floor())
        except V.TrustError:
            pass
        else:
            raise V.TrustError("floor-not-lowered")
        floor = V.lower_release_floor(wire, stored, genesis)
        if "release_floor_seq" in case:
            got = None if floor.release is None else floor.release[0]
            if got != case["release_floor_seq"] or floor.anchor != stored.floor().anchor:
                raise V.TrustError("floor-not-lowered")
        V.decode(wire, genesis, floor=floor)
        return wire
    floor = None if previous_wire is None else V.decode(previous_wire, genesis).floor()
    bundle = V.decode(wire, genesis, highest_anchor=highest, floor=floor)
    if case["operation"] == "endpoint":
        raw = bytes.fromhex(case["endpoint_hex"])
        return V.check_endpoint(bundle, raw, after=case.get("after", 0)).raw
    return wire


class TestVtb1(unittest.TestCase):
    def test_golden_vectors(self):
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        genesis = bytes.fromhex(vectors["genesis_hex"])
        for case in vectors["cases"]:
            with self.subTest(case=case["name"]):
                if case["expect"] == "ok":
                    expected = case.get("endpoint_hex", case["wire_hex"])
                    self.assertEqual(_vector(case, genesis).hex(), expected)
                else:
                    with self.assertRaises(V.TrustError) as rejected:
                        _vector(case, genesis)
                    self.assertEqual(str(rejected.exception), case["expect"])

    def test_crc32c_check_value(self):
        self.assertEqual(V.crc32c(b"123456789"), 0xE3069283)

    def test_dangerous_sizes_precede_ce_and_crc(self):
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        cases = {case["name"]: case for case in vectors["cases"]}
        genesis = bytes.fromhex(vectors["genesis_hex"])
        for name in ("file_limit_plus_one", "anchor_count_exceeds_remaining",
                     "seal_count_exceeds_remaining", "length_crosses_crc_boundary",
                     "seal_4k_plus_one"):
            with self.subTest(name=name), mock.patch.object(V, "crc32c") as crc, \
                    mock.patch.object(V.ce, "ce_decode") as decode:
                with self.assertRaises(V.TrustError) as rejected:
                    _vector(cases[name], genesis)
                self.assertEqual(str(rejected.exception), cases[name]["expect"])
                crc.assert_not_called()
                decode.assert_not_called()

    def test_publish_floor_is_not_hand_filled(self):
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        genesis = bytes.fromhex(vectors["genesis_hex"])
        wire = bytes.fromhex(next(case["wire_hex"] for case in vectors["cases"]
                                  if case["name"] == "normal_history"))
        anchors, seals = _parts(wire)
        for published in (0, (1, b"\x00" * 32), {"release": 1}):
            with self.subTest(published=type(published).__name__):
                with self.assertRaises(V.TrustError) as rejected:
                    V.encode(anchors, seals, genesis, previous=published)
                self.assertEqual(str(rejected.exception), "publish-floor-hand-filled")
        with self.assertRaises(V.TrustError) as rejected:
            V.Floor((0, b"\x00" * 32), None, object())
        self.assertEqual(str(rejected.exception), "publish-floor-hand-filled")
        self.assertEqual(V.encode(anchors, seals, genesis, previous=wire), wire)


if __name__ == "__main__":
    if sys.argv[1:] in (["--generate"], ["--emit"]):
        payload = (json.dumps(_generate(), indent=2) + "\n").encode("utf-8")
        if sys.argv[1:] == ["--emit"]:
            sys.stdout.buffer.write(payload)
        else:
            VECTORS.write_bytes(payload)
    else:
        unittest.main()

