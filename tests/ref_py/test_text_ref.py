"""Python translation of every golden value in tests/e3_text.rs.

Run with:  python -m unittest -v test_text_ref
"""

import unittest

import text_ref as text
from text_ref import Class, TermKind


class NormalizeGolden(unittest.TestCase):
    def test_normalize_golden(self):
        cases = [
            ("ＡＢＣ１２３", "abc123"),
            ("Ｈｅｌｌｏ\u3000Ｗｏｒｌｄ", "hello world"),
            ("ｶﾞｷﾞｸﾞ", "ガギグ"),
            ("ﾊﾟﾋﾟ", "パピ"),
            ("ｱﾞ", "ア\u309B"),
            ("ｳﾞ", "ヴ"),
            ("ﾜﾞ", "ヷ"),
            ("ﾞ", "\u309B"),
            ("ｺﾝﾋﾟｭｰﾀｰ", "コンピューター"),
            ("Café", "cafe"),
            ("cafe\u0301", "cafe"),
            ("Straße", "strasse"),
            ("ÆON Œuvre", "aeon oeuvre"),
            ("ÉCOLE", "ecole"),
            ("ÅNGSTRÖM", "angstrom"),
            ("ŁÓDŹ", "lodz"),
            ("İstanbul", "istanbul"),
            ("か\u3099", "が"),
            ("は\u309A", "ぱ"),
            ("あ\u3099", "あ\u3099"),
            ("  a\t\n b\u00A0\u2003c  ", "a b c"),
            ("東京\u3000タワー", "東京 タワー"),
            ("", ""),
            ("\u3000 \u3000", ""),
        ]
        for src, want in cases:
            with self.subTest(src=src):
                self.assertEqual(text.normalize(src), want)

    def test_normalize_is_idempotent_on_its_output(self):
        for s in ["ＡＢＣ ｶﾞ Café", "東京 タワー", "Straße  ÆON", "c++ and C#"]:
            once = text.normalize(s)
            with self.subTest(s=s):
                self.assertEqual(text.normalize(once), once)


class LatinTable(unittest.TestCase):
    def test_latin_table_is_sorted_and_lower_case(self):
        for (a, _), (b, _) in zip(text.LATIN, text.LATIN[1:]):
            self.assertLess(a, b)
        for c, ascii_ in text.LATIN:
            with self.subTest(c=c):
                self.assertTrue(ascii_ and ascii_.isascii() and ascii_.islower())
                self.assertFalse(c.isupper())


class Classes(unittest.TestCase):
    def test_classes(self):
        cases = [
            ("a", Class.WORD),
            ("é", Class.WORD),
            ("9", Class.WORD),
            ("東", Class.DENSE),
            ("か", Class.DENSE),
            ("タ", Class.DENSE),
            ("한", Class.DENSE),
            ("ก", Class.DENSE),
            (chr(0x20000), Class.DENSE),
            (" ", Class.SEPARATOR),
            ("-", Class.SEPARATOR),
            ("、", Class.SEPARATOR),
            ("\u2014", Class.SEPARATOR),
            ("｡", Class.SEPARATOR),
        ]
        for ch, want in cases:
            with self.subTest(ch=ch):
                self.assertIs(text.classify(ch), want)


class TermRules(unittest.TestCase):
    def test_term_kinds(self):
        self.assertIs(text.term_kind("an"), TermKind.WORD)
        self.assertIs(text.term_kind("ban"), TermKind.SUBSTRING)
        self.assertIs(text.term_kind("c+"), TermKind.SUBSTRING)
        self.assertIs(text.term_kind("東"), TermKind.SUBSTRING)

    def test_term_matches(self):
        self.assertFalse(text.term_matches("an", "banana"))
        self.assertTrue(text.term_matches("an", "an apple"))
        self.assertTrue(text.term_matches("an", "banana-an"))
        self.assertTrue(text.term_matches("ban", "banana"))
        self.assertTrue(text.term_matches("c++", "i like c++ a lot"))
        self.assertTrue(text.term_matches("東", "東京"))
        self.assertFalse(text.term_matches("東京", "京東"))
        self.assertFalse(text.term_matches("of", "proof"))
        self.assertTrue(text.term_matches("of", "proof of work"))
        self.assertTrue(text.term_matches("an", "an東京"), "a dense scalar ends a word")


class QueryTermsAndColumns(unittest.TestCase):
    def test_query_terms(self):
        self.assertEqual(text.query_terms("  Café   ＡＢ "), ["cafe", "ab"])
        self.assertTrue(text.query_terms("\u3000 ") == [])

    def test_matches_all(self):
        cols = ["new", "york"]
        self.assertTrue(
            text.matches_all(text.query_terms("new york"), cols),
            "terms may sit in different columns",
        )
        self.assertFalse(
            text.matches_all(text.query_terms("wyo"), cols),
            "a term never spans two columns",
        )
        self.assertFalse(text.matches_all(text.query_terms("new jersey"), cols))


class FnvAndMix(unittest.TestCase):
    def test_reference_values(self):
        self.assertEqual(text.fnv1a64(b""), 0xCBF29CE484222325)
        self.assertEqual(text.fnv1a64(b"a"), 0xAF63DC4C8601EC8C)
        self.assertEqual(text.fnv1a64(b"foobar"), 0x85944171F73967E8)
        self.assertEqual(text.mix(0x9E3779B97F4A7C15), 0xE220A8397B1DCDAF)
        self.assertEqual(text.feature_hash(text.WORD_SHORT, "an"), 0xCCA55DF0E4618F03)
        self.assertEqual(text.feature_hash(text.DENSE_ONE, "東"), 0xC764C647864CD35C)


class FeaturesByHand(unittest.TestCase):
    def test_features(self):
        f = lambda c, s: (c, s)
        self.assertEqual(
            text.features("東京都"),
            [
                f(text.DENSE_ONE, "東"),
                f(text.DENSE_TWO, "東京"),
                f(text.DENSE_ONE, "京"),
                f(text.DENSE_TWO, "京都"),
                f(text.DENSE_ONE, "都"),
            ],
        )
        self.assertEqual(
            text.features("abcd ab"),
            [f(text.WORD_TRI, "abc"), f(text.WORD_TRI, "bcd"), f(text.WORD_SHORT, "ab")],
        )
        self.assertEqual(
            text.features("x東y"),
            [f(text.WORD_SHORT, "x"), f(text.DENSE_ONE, "東"), f(text.WORD_SHORT, "y")],
        )
        self.assertEqual(text.features("--- ..."), [])

    def test_three_char_run_is_a_whole_word(self):
        # The goldens pin this: a three-character run is tagged WORD_SHORT, not
        # WORD_TRI for short tokens.
        self.assertEqual(text.features("the"), [(text.WORD_SHORT, "the")])


class FingerprintGolden(unittest.TestCase):
    def test_golden(self):
        cases = [
            (["the quick brown fox"], 0x4975998839138464),
            (["東京都 渋谷区"], 0x7182C15144480251),
            (
                ["weather report for the 0800 slot", "データ番号を確認した"],
                0xCD0414E572027772,
            ),
            (["a", "b"], 0x884A82A084240322),
            (["ab"], 0x9F80CACE0202B8C9),
            (["--- ..."], None),
            ([], None),
        ]
        for texts, want in cases:
            with self.subTest(texts=texts):
                self.assertEqual(text.fingerprint(texts), want)

    def test_single_feature_is_its_hash(self):
        self.assertEqual(
            text.fingerprint(["ab"]), text.feature_hash(text.WORD_SHORT, "ab")
        )

    def test_two_features_ties_are_zero(self):
        both = text.feature_hash(text.WORD_SHORT, "a") & text.feature_hash(
            text.WORD_SHORT, "b"
        )
        self.assertEqual(text.fingerprint(["a", "b"]), both)


class FingerprintStability(unittest.TestCase):
    def test_moves_little_for_a_small_edit(self):
        a = text.fingerprint(
            [text.normalize("Please water the garden plants every morning before work today")]
        )
        b = text.fingerprint(
            [text.normalize("Please water the garden plants every morning before work now")]
        )
        self.assertIsNotNone(a)
        self.assertIsNotNone(b)
        self.assertLess(text.distance(a, b), 16, "distance %d" % text.distance(a, b))
        self.assertEqual(text.distance(a, a), 0)


if __name__ == "__main__":
    unittest.main()
