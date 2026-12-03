# -*- coding: utf-8 -*-
"""Product-name strings for the Python references.

PREFIX is the only literal of the product name. Domain
separators, the SSHSIG namespace, and text headers are derived from it.
Change PREFIX, then run gen_all_vectors.py, to recompute vectors.

Protocol magics (SSHSIG, VLZ1, and the section-9 column magics) do not
contain the product name. They live here so a rename has one module to
read, and they stay fixed when PREFIX changes.
"""

from __future__ import annotations

PREFIX = b"cretula"
NAME = PREFIX.decode("ascii")

# SSHSIG namespace (the -n / namespaces= value). Not the six-byte magic.
NS = PREFIX


def domain(tail):
    """b'{PREFIX}/v1/{tail}\\0'."""
    return PREFIX + b"/v1/" + tail.encode("ascii") + b"\0"


DOM_ADOPT = domain("adopt")
DOM_ANCHOR = domain("anchor")
DOM_ANCHOR_ID = domain("anchor-id")
DOM_ATTRIB = domain("attrib")
DOM_BATCH = domain("batch")
DOM_BATCH_LEAF = domain("batch-leaf")
DOM_CHANGE = domain("change")
DOM_CHANGE_DIGEST = domain("change-digest")
DOM_CHANGE_PARAMS = domain("change-params")
DOM_CLAIM = domain("claim")
DOM_CLAIM_SIG = domain("claim-sig")
DOM_COMMIT = domain("commit")
DOM_CONFIRM_BOUND = domain("confirm-bound")
DOM_CONFIRM_REASON = domain("confirm-reason")
DOM_CONTENT = domain("content")
DOM_DB = domain("db")
DOM_ELEMENT = domain("element")
DOM_FIELD = domain("field")
DOM_FREEZE = domain("freeze")
DOM_FREEZE_SIG = domain("freeze-sig")
DOM_GRANT = domain("grant")
DOM_GRANT_SIG = domain("grant-sig")
DOM_INV_INSTANCE = domain("inv-instance")
DOM_LEVEL = domain("level")
DOM_MERKLE = domain("merkle")
DOM_NODE = domain("node")
DOM_NONCE_MERGE = domain("nonce-merge")
DOM_OBJECT = domain("object")
DOM_PATH = domain("path")
DOM_RECORD = domain("record")
DOM_REPORT = domain("report")
DOM_REPORT_NONCE = domain("report-nonce")
DOM_REPORT_UNDELETE = domain("report/undelete")
DOM_REVERT = domain("revert")
DOM_SEAL = domain("seal")
DOM_SEAL_ID = domain("seal-id")
DOM_SESSION = domain("session")
DOM_SESSION_NONCE = domain("session-nonce")
DOM_STATE = domain("state")
DOM_SUSPEND = domain("suspend")
DOM_SUSPEND_SIG = domain("suspend-sig")
DOM_TRUST_VIEW = domain("trust-view")
DOM_UNATTRIBUTED = domain("unattributed")
DOM_VCOMMIT = domain("vcommit")

# Text headers. The version digit is part of the format, not the product name.
PROOF_HEADER = NAME + "-proof 1"
VTX_HEADER_STEM = NAME + "-text 1"
INDEX_FORMAT = NAME + "-index-ref/2"

# Protocol magics.
SSHSIG_MAGIC = b"SSHSIG"
VLZ_MAGIC = b"VLZ1"
MAGIC_SEG1 = b"SEG1"
MAGIC_IDC1 = b"IDC1"
MAGIC_SCN1 = b"SCN1"
MAGIC_TXT1 = b"TXT1"
MAGIC_SMH1 = b"SMH1"
