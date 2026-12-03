"""Reference for the J1 gate's PurgeHeld hold (`e8-step-10`): key space 0x06
(`0x06 | claim_id[32]`) and blob 0x08:

    0x08 | 0x01 | state u8 (1 open, 2 released, 3 masked) | by[32]
    | LEB(len) claim table | LEB(len) claim id
    | LEB(n) | n x (LEB(len) table | LEB(len) id | record_hash[32])
    | signer: 0x00, or 0x01 | LEB(len) | key (32-byte Ed25519 or the
      535-byte RSA-4096 blob)

`by` is not zero exactly when the state is 2; the claim table is 1 to 100
bytes and the id 1 to 512, without NUL. Running this file writes
j1_hold_vectors.txt; tests/j1_hold_vectors.rs checks every line against
the engine. One line per case: `<leaf|key> <name> <ok|corrupt> <hex>`.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "j1_hold_vectors.txt")

RSA_PREFIX = bytes([0, 0, 0, 7]) + b"ssh-rsa" + bytes([0, 0, 0, 3, 1, 0, 1, 0, 0, 2, 1, 0])


def leb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def text(s):
    b = s if isinstance(s, bytes) else s.encode("utf-8")
    return leb(len(b)) + b


def H(n):
    return bytes([n]) * 32


ZERO = bytes(32)
ED = H(0x11)
RSA = RSA_PREFIX + bytes([0xC3]) + bytes([0x5A]) * 510 + bytes([0x01])
CLAIM_ID = "ab" * 32


def key(claim_id):
    return b"\x06" + claim_id


def leaf(state, by, table, id_, targets, signer):
    if (state == 2) == (by == ZERO):
        raise ValueError("by is set exactly when released")
    if not (1 <= len(table.encode()) <= 100 and 1 <= len(id_.encode()) <= 512):
        raise ValueError("claim key bounds")
    out = bytes([0x08, 0x01, state]) + by + text(table) + text(id_) + leb(len(targets))
    for t, i, h in targets:
        out += text(t) + text(i) + h
    out += b"\x00" if signer is None else b"\x01" + leb(len(signer)) + signer
    return out


def cases():
    ok = [
        ("open_unsigned", leaf(1, ZERO, "_claims", CLAIM_ID, [("notes", "secret", H(1))], None)),
        ("released_ed25519", leaf(2, H(9), "_claims", CLAIM_ID, [("notes", "a", H(2)), ("notes", "b", H(3))], ED)),
        ("masked_rsa_no_target", leaf(3, ZERO, "_claims", CLAIM_ID, [], RSA)),
        ("open_odd_target_text", leaf(1, ZERO, "_claims", CLAIM_ID, [("", "", H(4)), ("t\u00e9", "x" * 200, H(5))], ED)),
    ]
    base = ok[0][1]
    bad = [
        ("state_zero", base[:2] + b"\x00" + base[3:]),
        ("state_four", base[:2] + b"\x04" + base[3:]),
        ("state_ff", base[:2] + b"\xff" + base[3:]),
        ("released_without_by", base[:2] + b"\x02" + base[3:]),
        ("open_with_by", base[:3] + H(9) + base[35:]),
        ("wrong_tag", b"\x07" + base[1:]),
        ("wrong_version", base[:1] + b"\x02" + base[2:]),
        ("trailing_byte", base + b"\x00"),
        ("truncated", base[:-1]),
        ("signer_flag_two", base[:-1] + b"\x02"),
        ("signer_short_key", base[:-1] + b"\x01" + leb(31) + H(1)[:31]),
        ("empty_claim_table", bytes([0x08, 0x01, 1]) + ZERO + text("") + text(CLAIM_ID) + leb(0) + b"\x00"),
        ("claim_table_with_nul", bytes([0x08, 0x01, 1]) + ZERO + text("_cl\x00") + text(CLAIM_ID) + leb(0) + b"\x00"),
        ("target_not_utf8", bytes([0x08, 0x01, 1]) + ZERO + text("_claims") + text(CLAIM_ID) + leb(1) + text(b"\xff") + text("x") + H(1) + b"\x00"),
        ("count_past_end", bytes([0x08, 0x01, 1]) + ZERO + text("_claims") + text(CLAIM_ID) + leb(2) + text("t") + text("x") + H(1) + b"\x00"),
        ("long_leb_length", bytes([0x08, 0x01, 1]) + ZERO + b"\x87\x00" + b"_claims" + text(CLAIM_ID) + leb(0) + b"\x00"),
        ("empty", b""),
    ]
    keys_ok = [("hold_key", key(H(7)))]
    keys_bad = [("hold_key_short", b"\x06" + H(7)[:31]), ("hold_key_long", b"\x06" + H(7) + b"\x00"), ("hold_key_bare", b"\x06")]
    lines = []
    for name, b in ok:
        lines.append(f"leaf {name} ok {b.hex()}")
    for name, b in bad:
        lines.append(f"leaf {name} corrupt {b.hex()}")
    for name, b in keys_ok:
        lines.append(f"key {name} ok {b.hex()}")
    for name, b in keys_bad:
        lines.append(f"key {name} corrupt {b.hex()}")
    return lines


def main():
    lines = cases()
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"j1_hold_ref: {len(lines)} cases -> {OUT}")


if __name__ == "__main__":
    main()
