"""Text normalization v1, character classes, term matching, and SimHash v1.

A standard-library-only Python 3 reference implementation of full-text
normalization, character classes, whole-word vs substring matching, and
SimHash v1. Wire-format constants matching the Rust implementation are defined
as module constants.
"""

from __future__ import annotations

import unicodedata
from enum import Enum
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

__all__ = [
    "NORMALIZE_VERSION",
    "SIMHASH_VERSION",
    "LATIN",
    "DENSE_ONE",
    "DENSE_TWO",
    "WORD_TRI",
    "WORD_SHORT",
    "Class",
    "TermKind",
    "normalize",
    "classify",
    "term_kind",
    "term_matches",
    "query_terms",
    "matches_all",
    "features",
    "feature_hash",
    "fnv1a64",
    "mix",
    "fingerprint",
    "distance",
]

NORMALIZE_VERSION = 1
SIMHASH_VERSION = 1

MASK64 = (1 << 64) - 1
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3

# Feature-class tags.  These four byte values are part of the wire format of a
# feature hash.
DENSE_ONE = 1
DENSE_TWO = 2
WORD_TRI = 3
WORD_SHORT = 4


class Class(Enum):
    """Character class used for run segmentation and word boundaries."""

    WORD = "word"
    DENSE = "dense"
    SEPARATOR = "separator"


class TermKind(Enum):
    """How a query term is compared against normalized text."""

    WORD = "word"
    SUBSTRING = "substring"


# --------------------------------------------------------------------------
# Latin de-accent table
# --------------------------------------------------------------------------

_HANDWRITTEN: Tuple[Tuple[str, str], ...] = (
    ("ß", "ss"),
    ("æ", "ae"),
    ("œ", "oe"),
    ("ø", "o"),
    ("đ", "d"),
    ("ð", "d"),
    ("ħ", "h"),
    ("ı", "i"),
    ("ĳ", "ij"),
    ("ł", "l"),
    ("ŀ", "l"),
    ("ŋ", "n"),
    ("ŧ", "t"),
    ("þ", "th"),
    ("ſ", "s"),
    ("ĸ", "k"),
    ("ƀ", "b"),
    ("ƒ", "f"),
    ("ǥ", "g"),
    ("ƶ", "z"),
    ("ǆ", "dz"),
    ("ǉ", "lj"),
    ("ǌ", "nj"),
    ("ǳ", "dz"),
    ("ẜ", "s"),
    ("ẝ", "s"),
)

_MARK_LO, _MARK_HI = 0x0300, 0x036F


def _strip_marks(s: str) -> str:
    return "".join(c for c in s if not (_MARK_LO <= ord(c) <= _MARK_HI))


def _build_latin() -> Tuple[Tuple[str, str], ...]:
    """lowercase accented char -> ASCII letters, via NFD then NFKD."""
    table = {}
    for lo, hi in ((0x00C0, 0x024F), (0x1E00, 0x1EFF)):
        for cp in range(lo, hi + 1):
            low = chr(cp).lower()
            if len(low) != 1 or not low.isalpha():
                continue
            folded = _strip_marks(unicodedata.normalize("NFD", low))
            if not (folded and folded.isascii() and folded.isalpha()):
                folded = _strip_marks(unicodedata.normalize("NFKD", low))
                if not (folded and folded.isascii() and folded.isalpha()):
                    continue
            table[low] = folded.lower()
    for ch, ascii_ in _HANDWRITTEN:
        table[ch] = ascii_
    return tuple(sorted(table.items()))


LATIN: Tuple[Tuple[str, str], ...] = _build_latin()
_LATIN_MAP = dict(LATIN)


# --------------------------------------------------------------------------
# Character classes
# --------------------------------------------------------------------------

def _dense_ranges() -> Tuple[Tuple[int, int], ...]:
    """Script blocks that are indexed per character ("dense" scripts)."""
    return (
        # Han
        (0x2E80, 0x2EFF),    # CJK radicals supplement
        (0x3400, 0x4DBF),    # CJK ext A
        (0x4E00, 0x9FFF),    # CJK unified
        (0xF900, 0xFAFF),    # CJK compatibility ideographs
        (0x20000, 0x2FA1F),  # CJK ext B..F + compatibility supplement
        (0x30000, 0x323AF),  # CJK ext G..H
        # Hiragana / Katakana (whole blocks, so U+30FB counts as dense)
        (0x3040, 0x30FF),
        (0x31F0, 0x31FF),
        # Hangul
        (0x1100, 0x11FF),
        (0x3130, 0x318F),
        (0xA960, 0xA97F),
        (0xAC00, 0xD7AF),
        (0xD7B0, 0xD7FF),
        # Thai, Lao, Khmer, Myanmar
        (0x0E00, 0x0E7F),
        (0x0E80, 0x0EFF),
        (0x1000, 0x109F),
        (0xA9E0, 0xA9FF),
        (0xAA60, 0xAA7F),
        (0x1780, 0x17FF),
    )


_DENSE = _dense_ranges()


def classify(c: str) -> Class:
    """Classify one character (already normalized or not)."""
    cp = ord(c)
    for lo, hi in _DENSE:
        if lo <= cp <= hi:
            return Class.DENSE
    if c.isalnum():
        return Class.WORD
    return Class.SEPARATOR


# --------------------------------------------------------------------------
# Normalization, version 1
# --------------------------------------------------------------------------

_HW_KATAKANA = range(0xFF66, 0xFF9E)   # halfwidth katakana letters
_HW_VOICED = "\uFF9E"
_HW_SEMI = "\uFF9F"
_SPACING_VOICED = "\u309B"
_SPACING_SEMI = "\u309C"


def _is_katakana(c: str) -> bool:
    return 0x30A0 <= ord(c) <= 0x30FF


def _halfwidth_katakana(s: str) -> str:
    """Halfwidth katakana -> fullwidth, composing voicing marks.

    A voicing mark that has a precomposed fullwidth form (カ+゛ -> ガ) is
    composed; otherwise it becomes the spacing mark U+309B / U+309C
    (ア+゛ -> ア゛), matching the golden vectors.
    """
    out: List[str] = []
    for c in s:
        cp = ord(c)
        if cp in _HW_KATAKANA:
            out.append(unicodedata.normalize("NFKC", c))
        elif c == _HW_VOICED or c == _HW_SEMI:
            mark = "\u3099" if c == _HW_VOICED else "\u309A"
            spacing = _SPACING_VOICED if c == _HW_VOICED else _SPACING_SEMI
            if out and _is_katakana(out[-1]):
                composed = unicodedata.normalize("NFKC", out[-1] + mark)
                if len(composed) == 1:
                    out[-1] = composed
                else:
                    out.append(spacing)
            else:
                out.append(spacing)
        else:
            out.append(c)
    return "".join(out)


def _fullwidth_ascii(s: str) -> str:
    out = []
    for c in s:
        cp = ord(c)
        if 0xFF01 <= cp <= 0xFF5E:
            out.append(chr(cp - 0xFEE0))
        elif cp == 0x3000:
            out.append(" ")
        else:
            out.append(c)
    return "".join(out)


def _deaccent(s: str) -> str:
    mapped = "".join(_LATIN_MAP.get(c, c) for c in s)
    return _strip_marks(mapped)


def _collapse_space(s: str) -> str:
    out = []
    in_space = True  # trims leading whitespace
    for c in s:
        if c.isspace():
            if not in_space:
                out.append(" ")
                in_space = True
        else:
            out.append(c)
            in_space = False
    if out and out[-1] == " ":
        out.pop()
    return "".join(out)


def normalize(s: str) -> str:
    """Full-text normalization version 1.

    Order: lowercase, halfwidth katakana -> fullwidth, fullwidth ASCII ->
    halfwidth, NFC compose, de-accent, collapse whitespace.
    """
    s = s.lower()
    s = _halfwidth_katakana(s)
    s = _fullwidth_ascii(s)
    s = unicodedata.normalize("NFC", s)
    s = _deaccent(s)
    return _collapse_space(s)


# --------------------------------------------------------------------------
# Terms and matching
# --------------------------------------------------------------------------

def _is_ascii_alnum(c: str) -> bool:
    return c.isascii() and c.isalnum()


def term_kind(term: str) -> TermKind:
    """Short Latin words match whole words, everything else as a substring."""
    if len(term) < 3 and term and all(_is_ascii_alnum(c) for c in term):
        return TermKind.WORD
    return TermKind.SUBSTRING


def _boundary(text: str, i: int) -> bool:
    """True when position ``i`` is not inside a Word run."""
    return i < 0 or i >= len(text) or classify(text[i]) is not Class.WORD


def term_matches(term: str, text: str) -> bool:
    """Does ``term`` occur in ``text`` under its term kind's rule?"""
    if not term:
        return False
    if term_kind(term) is TermKind.SUBSTRING:
        return term in text
    start = text.find(term)
    while start >= 0:
        end = start + len(term)
        if _boundary(text, start - 1) and _boundary(text, end):
            return True
        start = text.find(term, start + 1)
    return False


def query_terms(query: str) -> List[str]:
    """Normalize a query and split it into whitespace-separated terms."""
    n = normalize(query)
    return n.split(" ") if n else []


def matches_all(terms: Sequence[str], columns: Sequence[str]) -> bool:
    """Every term must match inside some single column; terms never span."""
    for term in terms:
        if not any(term_matches(term, col) for col in columns):
            return False
    return True


# --------------------------------------------------------------------------
# SimHash, version 1
# --------------------------------------------------------------------------

def fnv1a64(data: bytes) -> int:
    """FNV-1a 64."""
    h = FNV_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def mix(x: int) -> int:
    """SplitMix64 finalizer; mix(0x9e3779b97f4a7c15) is SplitMix64(0)'s first output."""
    z = x & MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return (z ^ (z >> 31)) & MASK64


def feature_hash(tag: int, feature: str) -> int:
    """hash = mix(fnv1a64(tag_byte || utf8(feature)))."""
    return mix(fnv1a64(bytes((tag,)) + feature.encode("utf-8")))


def _runs(text: str) -> Iterator[Tuple[Class, str]]:
    """Maximal runs of one non-separator class; separators are dropped."""
    run: List[str] = []
    kind: Optional[Class] = None
    for c in text:
        k = classify(c)
        if k is Class.SEPARATOR:
            if run:
                yield kind, "".join(run)
                run, kind = [], None
            continue
        if k is not kind:
            if run:
                yield kind, "".join(run)
            run, kind = [], k
        run.append(c)
    if run:
        yield kind, "".join(run)


def _word_features(run: str) -> Iterator[Tuple[int, str]]:
    if len(run) <= 3:
        # A run of three or fewer characters is one whole-word feature.  Note
        # that a three-character run is *not* tagged WORD_TRI even though its
        # only trigram equals the run.
        yield WORD_SHORT, run
    else:
        for i in range(len(run) - 2):
            yield WORD_TRI, run[i:i + 3]


def _dense_features(run: str) -> Iterator[Tuple[int, str]]:
    for i, c in enumerate(run):
        yield DENSE_ONE, c
        if i + 1 < len(run):
            yield DENSE_TWO, run[i:i + 2]


def features(text: str) -> List[Tuple[int, str]]:
    """The gram/feature sequence for one normalized text, in text order."""
    out: List[Tuple[int, str]] = []
    for kind, run in _runs(text):
        if kind is Class.DENSE:
            out.extend(_dense_features(run))
        else:
            out.extend(_word_features(run))
    return out


def fingerprint(texts: Iterable[str]) -> Optional[int]:
    """64-bit SimHash of one or more normalized texts, or None if no features.

    Every feature contributes +1/-1 to each bit position; a bit is set when
    its sum is strictly positive (ties stay 0).  Duplicate features are not
    collapsed: each occurrence contributes again.
    """
    sums = [0] * 64
    any_feature = False
    for text in texts:
        for tag, feat in features(text):
            any_feature = True
            h = feature_hash(tag, feat)
            for i in range(64):
                sums[i] += 1 if (h >> i) & 1 else -1
    if not any_feature:
        return None
    out = 0
    for i in range(64):
        if sums[i] > 0:
            out |= 1 << i
    return out


def distance(a: int, b: int) -> int:
    """Hamming distance."""
    return bin((a ^ b) & MASK64).count("1")
