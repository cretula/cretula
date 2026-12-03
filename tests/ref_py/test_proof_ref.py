"""Tests for proof_ref.py against the two fixed text vectors in e2d_proof.rs.

Run with:  python test_proof_ref.py
"""

import base64
import dataclasses
import unittest

import names
import proof_ref as pr

# VERBATIM from tests/e2d_proof.rs (GOLDEN_DB / GOLDEN_STATE).  These are
# byte-exact, including the final LF.
GOLDEN_DB = names.PROOF_HEADER + "\n" + r"""root db v1:ce4ee593cdeb51c345d5f15dc088c4175b8edcd5cd4827eb1642eae4a6ed2ed8
tree db
table t
id é\u{20}1
open 1 -
begin
AQHOTuWTzetRw0XV8V3AiMQXW47c1c1IJ+sWQurkpu0u2AABdATDqSAxAQF1yxNI
QJZzRKZ7QBE/pcQITuzgG4arNVkt6EHyJBdzEvsBSgAAAWFLkrb5uAfePhGvbOAk
XVCuZVKo3ohf3NVhdc99KsdlvgAEw6kgMRFeuU+h4WF9PVCye3M3VLWTek9bjSth
xsyZB1KL8xuRAgIBAAEtAQEBAQEBAQEBAQEBAQEBAQMFAXgBNepUrkldsTltejkQ
9JJuonwRffxn1O+M6b+sKMD26bw=
end
"""

GOLDEN_STATE = names.PROOF_HEADER + "\n" + r"""root state v1:6269f3cf40ae682e55231accb53f69e222a6521d549475e04f8e149ae6ef5758
tree level 1
table t
id a
open 0
begin
AQFiafPPQK5oLlUjGsy1P2niIqZSHVSUdeBPjhSa5u9XWAEBAc5O5ZPN61HDRdXx
XcCIxBdbjtzVzUgn6xZC6uSm7S7YAAF0AWEAAUoAAAFhS5K2+bgH3j4Rr2zgJF1Q
rmVSqN6IX9zVYXXPfSrHZb4ABMOpIDERXrlPoeFhfT1QsntzN1S1k3pPW40rYcbM
mQdSi/MbkQBLkrb5uAfePhGvbOAkXVCuZVKo3ohf3NVhdc99Ksdlvg==
end
"""

VECTORS = {"db": GOLDEN_DB, "state": GOLDEN_STATE}


def replace_once(text, old, new):
    assert old in text, f"mutation source missing: {old!r}"
    return text.replace(old, new, 1)


def mutate_body(text):
    """Change one Base64 character inside the body."""
    lines = text.split("\n")
    start = lines.index("begin") + 1
    line = lines[start]
    first = line[0]
    lines[start] = ("B" if first == "A" else "A") + line[1:]
    return "\n".join(lines)


class GoldenVectors(unittest.TestCase):
    def test_vectors_parse_and_verify(self):
        for name, text in VECTORS.items():
            with self.subTest(vector=name):
                ok, why = pr.explain_text(text)
                self.assertTrue(ok, why)

    def test_parse_text_returns_model_and_rewrites_exactly(self):
        p = pr.parse_text(GOLDEN_DB)
        self.assertEqual(p.anchor.kind, "db")
        self.assertEqual(p.anchor.tree, "db")
        self.assertEqual(p.table, "t")
        self.assertEqual(p.id, "é 1")
        self.assertEqual(len(p.nodes), 1)
        self.assertEqual(p.nodes[0].height, 0)
        self.assertEqual([k for k, _ in p.nodes[0].entries], ["a", "é 1"])
        self.assertEqual(pr.render_text(p), GOLDEN_DB)
        self.assertEqual(p.raw, pr.encode_proof(p))

    def test_state_vector_anchor(self):
        p = pr.parse_text(GOLDEN_STATE)
        self.assertEqual(p.anchor.kind, "state")
        self.assertEqual((p.anchor.tree, p.anchor.level), ("level", 1))
        self.assertNotEqual(p.anchor.db_root, p.root)
        self.assertEqual(
            p.anchor.db_root.hex(),
            "ce4ee593cdeb51c345d5f15dc088c4175b8edcd5cd4827eb1642eae4a6ed2ed8",
        )
        self.assertEqual(p.anchor.levels, ())

    def test_hashes_recompute_to_the_root_line(self):
        # Independent reconstruction of the values written in the vectors.
        p = pr.parse_text(GOLDEN_DB)
        leaf_hash = p.nodes[0].entries[-1][1]
        table_root = pr._node_hash(p.nodes[0].raw)
        other = dict(p.tables)
        db_root = pr._db_root([(p.table, table_root)] + list(p.tables))
        self.assertEqual(db_root, p.root)
        self.assertEqual(db_root.hex(), GOLDEN_DB.split("\n")[1].split("v1:")[1])
        self.assertEqual(table_root.hex(),
                         "f8022d3ef24713d8e559f114b4d9a752bd27de3b6e75b5774e76723f8d42694a")
        self.assertEqual(leaf_hash.hex(),
                         "115eb94fa1e1617d3d50b27b733754b5937a4f5b8d2b61c6cc9907528bf31b91")
        self.assertEqual(other["u"].hex(),
                         "cb134840967344a67b40113fa5c4084eece01b86ab35592de841f224177312fb")

    def test_state_hash_recomputes(self):
        p = pr.parse_text(GOLDEN_STATE)
        table_root = pr._node_hash(p.nodes[-1].raw)
        level_root = pr._db_root([(p.table, table_root)] + list(p.tables))
        state = pr._state_hash(p.anchor.db_root, [(1, level_root)])
        self.assertEqual(state, p.root)


class MutationsMustFail(unittest.TestCase):
    def assert_rejected(self, text):
        ok, why = pr.explain_text(text)
        self.assertFalse(ok, "mutation accepted")

    def test_root_changed(self):
        for name, text in VECTORS.items():
            with self.subTest(vector=name):
                root = "ce4e" if name == "db" else "6269"
                self.assert_rejected(replace_once(text, "v1:" + root, "v1:" + root[:-1]
                                                  + ("5" if root[-1] != "5" else "6")))

    def test_root_hex_case_changed(self):
        for name, text in VECTORS.items():
            with self.subTest(vector=name):
                prefix = "v1:ce4e" if name == "db" else "v1:6269f3cf"
                upper = "v1:" + prefix[3:].upper()
                self.assert_rejected(replace_once(text, prefix, upper))

    def test_base64_content_changed(self):
        for name, text in VECTORS.items():
            with self.subTest(vector=name):
                self.assert_rejected(mutate_body(text))

    def test_open_count_changed(self):
        self.assert_rejected(replace_once(GOLDEN_DB, "open 1 -", "open 2 -"))
        self.assert_rejected(replace_once(GOLDEN_DB, "open 1 -", "open 0 -"))
        self.assert_rejected(replace_once(GOLDEN_DB, "open 1 -", "open 1"))
        self.assert_rejected(replace_once(GOLDEN_STATE, "open 0", "open 1"))
        self.assert_rejected(replace_once(GOLDEN_STATE, "open 0", "open 00"))

    def test_name_escape_changed(self):
        # A different scalar in the escaped id.
        self.assert_rejected(replace_once(GOLDEN_DB, r"id é\u{20}1", r"id é\u{21}1"))
        # Non-canonical escape spelling (leading zero).
        self.assert_rejected(replace_once(GOLDEN_DB, r"\u{20}", r"\u{0020}"))
        # A raw space instead of the escape.
        self.assert_rejected(replace_once(GOLDEN_DB, r"id é\u{20}1", "id é 1"))
        # A different id name altogether (same escape syntax).
        self.assert_rejected(replace_once(GOLDEN_STATE, "id a", "id b"))
        # Table name.
        self.assert_rejected(replace_once(GOLDEN_STATE, "table t", "table u"))

    def test_text_frame_changes(self):
        self.assert_rejected(GOLDEN_DB.replace("\n", "\r\n"))
        self.assert_rejected(GOLDEN_DB[:-1])                      # no final LF
        self.assert_rejected(GOLDEN_DB + "\n")                    # two final LFs
        self.assert_rejected(" " + GOLDEN_DB)
        self.assert_rejected(replace_once(
            GOLDEN_DB, names.PROOF_HEADER, names.NAME + "-proof 2"))
        self.assert_rejected(replace_once(GOLDEN_DB, "tree db", "tree level 1"))
        self.assert_rejected(replace_once(GOLDEN_DB, "root db", "root state"))
        self.assert_rejected(replace_once(GOLDEN_DB, "begin", "Begin"))
        self.assert_rejected(replace_once(GOLDEN_DB, "\nend\n", "\nend"))
        self.assert_rejected(replace_once(GOLDEN_DB, "open 1 -", "open  1 -"))

    def test_binary_tampering_is_caught_by_verification(self):
        p = pr.parse_text(GOLDEN_DB)
        # The text rewrite makes a tampered body unparseable, so mutate the
        # parsed model and check that _verify rejects it.
        self.assertFalse(pr.verify_proof(dataclasses.replace(p, root=b"\x09" * 32)))
        rec = p.record
        bad_paths = dataclasses.replace(
            rec, paths=(dataclasses.replace(rec.paths[0],
                                            siblings=(b"\x00" * 32,)),))
        self.assertFalse(pr.verify_proof(dataclasses.replace(p, record=bad_paths)))
        bad_node = dataclasses.replace(
            p, nodes=(dataclasses.replace(
                p.nodes[0],
                raw=p.nodes[0].raw[:-1] + bytes([p.nodes[0].raw[-1] ^ 1])),))
        self.assertFalse(pr.verify_proof(bad_node))
        bad_id = dataclasses.replace(p, id="a")
        self.assertFalse(pr.verify_proof(bad_id))

    def test_state_binary_tampering(self):
        p = pr.parse_text(GOLDEN_STATE)
        anchor = dataclasses.replace(p.anchor, level=2)
        self.assertFalse(pr.verify_proof(dataclasses.replace(p, anchor=anchor)))
        anchor = dataclasses.replace(p.anchor, db_root=b"\x00" * 32)
        self.assertFalse(pr.verify_proof(dataclasses.replace(p, anchor=anchor)))
        self.assertFalse(pr.verify_proof(dataclasses.replace(p, root=b"\x00" * 32)))

    def test_slice_kind_is_refused(self):
        p = pr.parse_text(GOLDEN_DB)
        body = bytearray(p.raw)
        body[1] = 0x02                       # kind: slice
        b64 = base64.b64encode(bytes(body)).decode("ascii")
        lines = GOLDEN_DB.split("\n")
        start = lines.index("begin") + 1
        end = lines.index("end")
        lines[start:end] = [b64[i:i + 64] for i in range(0, len(b64), 64)]
        self.assert_rejected("\n".join(lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)
