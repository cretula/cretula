# -*- coding: utf-8 -*-
"""Python translation of ed25519_vectors.rs (RFC 8032 §7.1 + rejections).

Every test in the Rust material has a counterpart here, with the same
inputs and the same expectations.  Where the Rust test asserts a specific
Error variant, the Python test asserts the matching rejection code from
ed25519_ref.verify_with_reason, so the check is not merely "rejected" but
"rejected for the same reason".
"""

import unittest

from ed25519_ref import verify, verify_with_reason

# Group order L = 2^252 + 27742317777372353535851937790883648493.
# Byte encoding is little-endian, so the constant is spelled out as bytes
# exactly as in the Rust material.
ORDER = bytes(
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2,
        0xDE, 0xF9, 0xDE, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ]
)


def h(text):
    """Hex with whitespace allowed, like the Rust helper."""
    return bytes.fromhex("".join(text.split()))


VECTORS = [
    {
        "name": 'TEST 1',
        "public_key": 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
        "message": '',
        "signature": (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
    },
    {
        "name": 'TEST 2',
        "public_key": '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
        "message": '72',
        "signature": (
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    },
    {
        "name": 'TEST 3',
        "public_key": 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
        "message": 'af82',
        "signature": (
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        ),
    },
    {
        "name": 'TEST 1024',
        "public_key": '278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e',
        "message": (
            "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98"
            "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8"
            "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
            "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc"
            "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe"
            "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
            "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef"
            "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7"
            "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
            "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2"
            "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24"
            "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
            "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc"
            "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07"
            "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
            "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a"
            "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e"
            "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
            "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c"
            "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8"
            "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
            "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08"
            "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649"
            "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
            "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3"
            "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e"
            "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
            "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5"
            "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1"
            "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
            "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c"
            "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0"
        ),
        "signature": (
            "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
            "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"
        ),
    },
    {
        "name": 'SHA(abc)',
        "public_key": 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf',
        "message": (
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
        "signature": (
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
            "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
        ),
    },
]


class TestRFC8032Vectors(unittest.TestCase):
    def test_rfc8032_section_7_1(self):
        cases = VECTORS
        self.assertGreaterEqual(len(cases), 5)

        for case in cases:
            pk = h(case["public_key"])
            msg = h(case["message"])
            sig = h(case["signature"])

            if case["name"] == "TEST 1":
                self.assertEqual(msg, b"", case["name"])
            if case["name"] == "TEST 1024":
                self.assertEqual(len(msg), 1023, case["name"])
            if case["name"] == "SHA(abc)":
                self.assertEqual(len(msg), 64, case["name"])

            self.assertEqual(len(pk), 32, case["name"])
            self.assertEqual(len(sig), 64, case["name"])

            self.assertTrue(verify(pk, msg, sig), case["name"])
            self.assertIsNone(verify_with_reason(pk, msg, sig), case["name"])

    def test_flipped_signature_byte_fails(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        for i in range(len(sig)):
            bad = bytearray(sig)
            bad[i] ^= 0x01
            self.assertFalse(verify(pk, msg, bytes(bad)), "byte %d" % i)

        self.assertFalse(verify(pk, b"\x01", sig))

        case2 = VECTORS[1]
        pk2 = h(case2["public_key"])
        msg2 = bytearray(h(case2["message"]))
        sig2 = h(case2["signature"])
        msg2[0] ^= 0x01
        self.assertFalse(verify(pk2, bytes(msg2), sig2))


class TestRejections(unittest.TestCase):
    def test_scalar_not_below_group_order(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        # S = L itself.
        at_l = bytearray(sig)
        at_l[32:] = ORDER
        self.assertFalse(verify(pk, msg, bytes(at_l)))
        self.assertEqual(
            verify_with_reason(pk, msg, bytes(at_l)), "ScalarNotInRange"
        )

        # S + L, still 32 bytes (no carry).
        s = int.from_bytes(sig[32:], "little")
        total = s + int.from_bytes(ORDER, "little")
        self.assertTrue(total < 2**256, "S + L fits in 32 bytes")
        malleable = bytearray(sig)
        malleable[32:] = total.to_bytes(32, "little")
        self.assertFalse(verify(pk, msg, bytes(malleable)))
        self.assertEqual(
            verify_with_reason(pk, msg, bytes(malleable)), "ScalarNotInRange"
        )

    def test_noncanonical_points_are_rejected(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        # y = p = 2^255 - 19, outside the canonical range 0 .. p-1.
        y_eq_p = bytearray(b"\xff" * 32)
        y_eq_p[0] = 0xED
        y_eq_p[31] = 0x7F

        bad_r = bytearray(sig)
        bad_r[:32] = y_eq_p
        self.assertFalse(verify(pk, msg, bytes(bad_r)))
        self.assertEqual(verify_with_reason(pk, msg, bytes(bad_r)), "NonCanonicalR")

        self.assertFalse(verify(bytes(y_eq_p), msg, sig))
        self.assertEqual(
            verify_with_reason(bytes(y_eq_p), msg, sig), "NonCanonicalPublicKey"
        )

        # x = 0 with the sign bit set: non-canonical encoding of identity.
        neg_zero = bytearray(32)
        neg_zero[0] = 1
        neg_zero[31] = 0x80

        bad_r = bytearray(sig)
        bad_r[:32] = neg_zero
        self.assertFalse(verify(pk, msg, bytes(bad_r)))
        self.assertEqual(verify_with_reason(pk, msg, bytes(bad_r)), "NonCanonicalR")

        self.assertFalse(verify(bytes(neg_zero), msg, sig))
        self.assertEqual(
            verify_with_reason(bytes(neg_zero), msg, sig), "NonCanonicalPublicKey"
        )

    def test_small_order_points_are_rejected(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        identity = bytearray(32)
        identity[0] = 1

        order2 = bytearray(b"\xff" * 32)
        order2[0] = 0xEC
        order2[31] = 0x7F

        zero = bytearray(32)

        zero_odd = bytearray(32)
        zero_odd[31] = 0x80

        for point in (identity, order2, zero, zero_odd):
            point = bytes(point)
            self.assertFalse(verify(point, msg, sig), point.hex())
            self.assertEqual(
                verify_with_reason(point, msg, sig), "SmallOrderPublicKey", point.hex()
            )

            bad_r = bytearray(sig)
            bad_r[:32] = point
            self.assertFalse(verify(pk, msg, bytes(bad_r)), point.hex())
            self.assertEqual(
                verify_with_reason(pk, msg, bytes(bad_r)), "SmallOrderR", point.hex()
            )

    def test_length_errors(self):
        case = VECTORS[2]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        self.assertFalse(verify(pk[:31], msg, sig))
        self.assertEqual(
            verify_with_reason(pk[:31], msg, sig), "PublicKeyLength"
        )

        self.assertFalse(verify(pk, msg, sig[:63]))
        self.assertEqual(
            verify_with_reason(pk, msg, sig[:63]), "SignatureLength"
        )

        self.assertFalse(verify(b"", b"", b""))
        self.assertEqual(verify_with_reason(b"", b"", b""), "PublicKeyLength")

    def test_scalar_zero_and_neighbors_of_l(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        # S = 0 is in range, so it must be rejected by the equation, not
        # by the scalar-range check.
        at_zero = bytearray(sig)
        at_zero[32:] = b"\x00" * 32
        self.assertFalse(verify(pk, msg, bytes(at_zero)))
        self.assertNotEqual(
            verify_with_reason(pk, msg, bytes(at_zero)), "ScalarNotInRange"
        )

        # S = L - 1: in range, equation must fail.
        just_below = bytearray(ORDER)
        just_below[0] -= 1
        below = bytearray(sig)
        below[32:] = just_below
        self.assertFalse(verify(pk, msg, bytes(below)))
        self.assertNotEqual(
            verify_with_reason(pk, msg, bytes(below)), "ScalarNotInRange"
        )

        # S = L + 1: out of range.
        just_above = bytearray(ORDER)
        just_above[0] += 1
        above = bytearray(sig)
        above[32:] = just_above
        self.assertFalse(verify(pk, msg, bytes(above)))
        self.assertEqual(
            verify_with_reason(pk, msg, bytes(above)), "ScalarNotInRange"
        )

    def test_y_two_is_not_on_the_curve(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        y2 = bytearray(32)
        y2[0] = 0x02

        self.assertFalse(verify(bytes(y2), msg, sig))
        self.assertEqual(
            verify_with_reason(bytes(y2), msg, sig), "PublicKeyNotOnCurve"
        )

        bad_r = bytearray(sig)
        bad_r[:32] = y2
        self.assertFalse(verify(pk, msg, bytes(bad_r)))
        self.assertEqual(verify_with_reason(pk, msg, bytes(bad_r)), "RNotOnCurve")

    def test_order_eight_points_are_rejected(self):
        case = VECTORS[0]
        pk = h(case["public_key"])
        msg = h(case["message"])
        sig = h(case["signature"])

        order8 = h("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
        flipped = bytearray(order8)
        flipped[31] ^= 0x80

        for point in (order8, bytes(flipped)):
            self.assertFalse(verify(point, msg, sig), point.hex())
            self.assertEqual(
                verify_with_reason(point, msg, sig), "SmallOrderPublicKey", point.hex()
            )

            bad_r = bytearray(sig)
            bad_r[:32] = point
            self.assertFalse(verify(pk, msg, bytes(bad_r)), point.hex())
            self.assertEqual(
                verify_with_reason(pk, msg, bytes(bad_r)), "SmallOrderR", point.hex()
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
