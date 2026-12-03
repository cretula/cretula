# -*- coding: utf-8 -*-
"""Write every Python-computable vector file into a directory.

The copies next to this script are not modified. Pass the output directory
as the only argument:

    python3 gen_all_vectors.py DIR

Produced, with the same bytes each generator already writes:

    e8_vectors.json         test_e8_ref.vectors_payload
    evidence_vectors.json   test_evidence_ref.vectors_payload
    guard_vectors.json      guard_ref.vectors_json_text
    index_vectors.json      gen_index_vectors.build
    rules_cases.json        test_rules_ref.build_corpus
    trash_vectors.json      trash_ref.build_vectors
    versions_vectors.json   versions_ref.vectors_json_text

Not produced. These are not computable from this tree alone:

    rsa_vectors.json        OpenSSH signatures; rsa_sshsig_ref only verifies
    vlz_vectors.json        Rust VLZ blocks the tests compare against
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

_KEPT = (
    "e8_vectors.json",
    "evidence_vectors.json",
    "guard_vectors.json",
    "index_vectors.json",
    "rsa_vectors.json",
    "rules_cases.json",
    "trash_vectors.json",
    "versions_vectors.json",
    "vlz_vectors.json",
)


def _dumps(obj, **kwargs):
    return json.dumps(obj, **kwargs) + "\n"


def _match_newlines(name, text):
    """Use the original file's newline bytes so a rename diff is content only."""
    src = os.path.join(HERE, name)
    if not os.path.isfile(src):
        return text
    with open(src, "rb") as handle:
        raw = handle.read()
    if raw.count(b"\r\n") == raw.count(b"\n") and b"\r\n" in raw:
        return text.replace("\n", "\r\n")
    return text


def build_texts():
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import gen_index_vectors
    import guard_ref
    import test_e8_ref
    import test_evidence_ref
    import test_rules_ref
    import trash_ref
    import versions_ref

    e8_doc = {"note": test_e8_ref.NOTE, "vectors": test_e8_ref.vectors_payload()}
    return [
        ("e8_vectors.json", _dumps(
            e8_doc, ensure_ascii=False, indent=2, sort_keys=True)),
        ("evidence_vectors.json", _dumps(
            test_evidence_ref.vectors_payload(),
            ensure_ascii=False, indent=2)),
        ("guard_vectors.json", guard_ref.vectors_json_text()),
        ("index_vectors.json", _dumps(
            gen_index_vectors.build(),
            ensure_ascii=False, indent=1)),
        ("rules_cases.json", _dumps(
            test_rules_ref.build_corpus(),
            ensure_ascii=True, separators=(",", ":"))),
        ("trash_vectors.json", _dumps(
            trash_ref.build_vectors(),
            ensure_ascii=False, indent=2)),
        ("versions_vectors.json", versions_ref.vectors_json_text()),
    ]


def main(argv):
    if len(argv) != 2 or not argv[1] or argv[1].startswith("-"):
        sys.stderr.write("usage: python3 gen_all_vectors.py DIR\n")
        return 2
    dest = os.path.abspath(argv[1])
    here = os.path.abspath(HERE)
    if os.path.normcase(dest) == os.path.normcase(here):
        sys.stderr.write("refusing to write into %s\n" % here)
        return 2
    os.makedirs(dest, exist_ok=True)
    for name in _KEPT:
        src = os.path.join(here, name)
        out = os.path.join(dest, name)
        if os.path.isfile(src) and os.path.isfile(out):
            if os.path.samefile(src, out):
                sys.stderr.write("refusing to overwrite %s\n" % src)
                return 2
    for name, text in build_texts():
        if not text.endswith("\n") and not text.endswith("\r\n"):
            text += "\n"
        text = _match_newlines(name, text)
        data = text.encode("utf-8")
        if data.startswith(b"\xef\xbb\xbf"):
            sys.stderr.write("refusing BOM: %s\n" % name)
            return 2
        path = os.path.join(dest, name)
        with open(path, "wb") as handle:
            handle.write(data)
        print("wrote %s (%d bytes)" % (path, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
