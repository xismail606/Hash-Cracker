"""Argon2id tests: official known-answer vectors, reference-library cross-checks,
round trips through the PHC codec, and malformed-string rejection.

Expected values come from three sources:

- RFC 9106 section 5.3 and the PHC winner's official known-answer files
  (``kats/argon2id`` for version 0x13, ``kats/argon2id_v16`` for version 0x10),
  which also publish the pre-hash digest and every memory block of each pass.
- The reference implementation's ``test.c`` Argon2id vectors.
- ``CROSS_CHECK_VECTORS``: produced by the reference library (libargon2 through
  argon2-cffi 25.1.0) after it reproduced the official vectors above. They cover
  inputs the official files lack: no secret or associated data, other tag
  lengths, and memory costs that are not multiples of ``4*p``.

The official 64 MiB hashcat example needs about a minute per candidate in pure
Python and only runs with ``HASHCRACK_SLOW_VECTORS=1``.
"""

import base64
import hashlib
import hmac
import os
import re
import struct
from array import array
from dataclasses import replace

import pytest

from hash_cracker.argon2 import (
    Argon2FormatError,
    Argon2Params,
    _fill_memory,
    _hash_prime,
    _pre_hash,
    argon2id_hash,
    argon2id_kdf,
    argon2id_verify,
    parse_argon2id,
)

SLOW_VECTORS = os.environ.get("HASHCRACK_SLOW_VECTORS") == "1"

SALT8 = b"somesalt"
SALT16 = bytes(range(16))
KEY = b"\x03" * 8
DATA = b"\x04" * 12
UNICODE_PASSWORD = "p\u00e4ssw\u00f6rd\u2713\u5bc6\u7801"

# RFC 9106 section 5.3 and the official known-answer files: 32 KiB, 3 passes,
# 4 lanes, 32-byte tag, with secret and associated data.
KAT_PASSWORD = b"\x01" * 32
KAT_SALT = b"\x02" * 16
KAT_TAG = {
    19: "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    16: "b64615f07789b66b645b67ee9ed3b377ae350b6bfcbb0fc95141ea8f322613c0",
}
KAT_PRE_HASH = {
    19: "2889de487eb42ae500c0007ed9252f1069eadec40d5765b485de6dc2437a67b8546a2f0a"
    "cc1a0882db8fcf74714b472e94df421a5da1112ffa11434370a1e997",
    16: "7065ab9c82b5f0e87128c7847a021d1e59aa16666fc8b4efaca3863fbfd65e0e8ba6f6"
    "09ebbc9b60e27822c824b7506fb9f95be90ee5842aac6ed6b7da673044",
}
# SHA-256 over the final memory (32 blocks of 128 little-endian words), as
# printed after the last pass in the same files.
KAT_FINAL_MEMORY_SHA256 = {
    19: "cd2bbfa8dac2bdd1d782761ca6ea4474c9715826ba971fcfc1998550a1d92bac",
    16: "5df0faaa3d7bb66d173db95a93f51acd2a44557a956081740f0c981d8314475d",
}
# First four words of block 0 as printed in the same files.
KAT_BLOCK0_HEAD = {
    19: ("6b2e09f10671bd43", "f69f5c27918a21be", "dea7810ea41290e1", "6787f7171870f893"),
    16: ("b7bb842644fb909e", "92e351e160803c45", "a9c24b300afd7b10", "182cf4233ee44cab"),
}

# Reference implementation test.c: Argon2id v=19, m=256 KiB, t=2, password
# "password", salt "somesalt". The encoded strings are the official ones.
TEST_C_VECTORS = [
    (
        1,
        "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe",
        "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
    ),
    (
        2,
        "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037",
        "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc",
    ),
]

# hashcat mode 34000 example hash (plaintext "hashcat"): m=65536, t=3, p=1.
HASHCAT_EXAMPLE = (
    "$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA"
    "$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU"
)


def b64(raw):
    return base64.b64encode(raw).rstrip(b"=").decode("ascii")


def unb64(text):
    return base64.b64decode(text + "=" * (-len(text) % 4))


def kat_kdf(version):
    return argon2id_kdf(
        KAT_PASSWORD,
        memory_kib=32,
        iterations=3,
        parallelism=4,
        salt=KAT_SALT,
        version=version,
        key=KEY,
        data=DATA,
    )


class TestOfficialVectors:
    @pytest.mark.parametrize("version", (16, 19))
    def test_kat_tag(self, version):
        assert kat_kdf(version).hex() == KAT_TAG[version]

    @pytest.mark.parametrize("version", (16, 19))
    def test_kat_pre_hash_digest(self, version):
        pre_hash = _pre_hash(
            KAT_PASSWORD,
            KAT_SALT,
            KEY,
            DATA,
            memory_kib=32,
            iterations=3,
            parallelism=4,
            version=version,
            out_len=32,
        )
        assert pre_hash.hex() == KAT_PRE_HASH[version]

    @pytest.mark.parametrize("version", (16, 19))
    def test_kat_first_block_words(self, version):
        # B[0][0] = H'(H_0 || LE32(0) || LE32(0)): exercises the long form of H'.
        block0 = _hash_prime(bytes.fromhex(KAT_PRE_HASH[version]) + struct.pack("<2I", 0, 0), 1024)
        words = struct.unpack("<128Q", block0)[:4]
        assert [f"{word:016x}" for word in words] == list(KAT_BLOCK0_HEAD[version])

    @pytest.mark.parametrize("version", (16, 19))
    def test_kat_final_memory(self, version):
        # Every word of all 32 blocks after the last pass, not just the tag.
        memory = array("Q", [0]) * (32 * 128)
        _fill_memory(
            memory,
            bytes.fromhex(KAT_PRE_HASH[version]),
            memory_blocks=32,
            iterations=3,
            parallelism=4,
            version=version,
        )
        assert hashlib.sha256(struct.pack("<4096Q", *memory)).hexdigest() == (
            KAT_FINAL_MEMORY_SHA256[version]
        )

    @pytest.mark.parametrize(("parallelism", "tag_hex", "phc"), TEST_C_VECTORS)
    def test_reference_test_c_vectors(self, parallelism, tag_hex, phc):
        tag = argon2id_kdf(
            b"password", memory_kib=256, iterations=2, parallelism=parallelism, salt=SALT8
        )
        assert tag.hex() == tag_hex
        stored = argon2id_hash(
            b"password", SALT8, memory_kib=256, iterations=2, parallelism=parallelism
        )
        assert stored == phc
        assert argon2id_verify("password", parse_argon2id(phc)) is True


# (version, m KiB, t, p, tag length, password, salt, tag) -- see the module docstring.
# Version 0x10 comes first: the official files cover it with a single vector.
UNICODE = UNICODE_PASSWORD.encode("utf-8")
CROSS_CHECK_VECTORS = [
    # The official known-answer inputs without secret/associated data, and the
    # test.c shapes (256 KiB, t=2).
    (16, 32, 3, 4, 32, b"password", SALT16, "d83eee24fa51ef1d2b3e0443256174a788c8638dc5acb493ca6b840fb5b1679c"),
    (16, 256, 2, 1, 32, b"password", SALT16, "30dfab37c382f57ddb91168131f081cde946c14da5282cb1e6d5d71482101e0e"),
    (16, 256, 2, 2, 32, b"password", SALT16, "e9c620fa5f23bdc9ec2073c8980de85055b35f0291cffa2f171cf5438212bf87"),
    # Smallest permitted memory, single- and multi-pass.
    (16, 8, 1, 1, 32, b"password", SALT16, "a6113e83ded0e747e7de5d0bfe4eec80e474e3bc4f97cf155d464dd75e9c258d"),
    (16, 8, 3, 1, 32, b"password", SALT16, "57a84e7ffef160313e4e1075196a535f557ca886bcb889e6a7685af4a6371fa1"),
    # Tag lengths.
    (16, 32, 2, 2, 4, b"password", SALT16, "8d4aa7cc"),
    (16, 32, 2, 2, 16, b"password", SALT16, "cb776df42b93d9d8eb1b7a1c18881cae"),
    (16, 32, 2, 2, 24, b"password", SALT16, "1a84978a3d02142689fc82020201ac14832b10173ffcc9c3"),
    (16, 32, 2, 2, 48, b"password", SALT16, "f4470ef1649ca5358e405d9b8bc849be566bc11bc77a64934f0834e0ea12340d97a4de517671311caf72177c8a864d47"),
    (16, 32, 2, 2, 64, b"password", SALT16, "eb1a83ecc2f9872c40eaf80e0fd466c873e13cd7e1dbbab5506554e092a4e4ce49dbea219633538d0bf4795cea0899074f39c739991b4452022bfad4cd0a5f59"),
    # Memory costs that round down to a multiple of 4*p.
    (16, 9, 1, 1, 32, b"password", SALT16, "b38653da6ccdf81d40fb795a619ff5c5ff22aade08ec014134b92eb2514a1f38"),
    (16, 23, 1, 2, 32, b"password", SALT16, "f019addf5df13202344d2ce9425b85b75fd03231decd8696983f0538a1c3d1e2"),
    (16, 47, 2, 4, 32, b"password", SALT16, "20505b9cd78619c02fbce83a94f2f6c187acd9c41c58f30a00a3f92bdf880a2a"),
    (16, 100, 2, 3, 32, b"password", SALT16, "6b9ae45908d2683f092212170433dd17bcbe27bbcecc1482c998eefa140855d9"),
    (16, 250, 2, 1, 32, b"password", SALT16, "14ef7f0e91be12da1232df3ca6147c0f41c1c6ef098da9740fdf590bade883ce"),
    (16, 1001, 1, 4, 32, b"password", SALT16, "9be8602760257975efb003c0fa75d31c5389a9e0204fd5f994b15a52b5c14b8b"),
    # Many lanes, including the p=32 limit.
    (16, 248, 1, 31, 32, b"password", SALT16, "898feb83918c0e966d94ab8874d0ea4d7e0d8ba14c4dce8319cd9c4dfcc3e01c"),
    (16, 256, 1, 32, 32, b"password", SALT16, "b500fe6b8f9a4cdafbe475b848e0a13d19cb5e4b2e5a6d795b32e2b0169aec02"),
    (16, 264, 2, 32, 32, b"password", SALT16, "c3cb6bc9971d8f3a785f5a5ffba35ec26ac5ebc0f88c0315d903beb2f65c99c8"),
    # Segments longer than 128 blocks (130 here) need a second address block.
    (16, 1040, 1, 2, 32, b"password", SALT16, "85adc721c312f8e6bc61d986662935f5687cb25f7baacb397b341c204abd9792"),
    # Password and salt shapes.
    (16, 32, 2, 1, 32, b"", SALT16, "6dcff417ec993650137fb43830496ebac5d8a49df35dbeb0a369f116c45b674f"),
    (16, 32, 2, 2, 32, UNICODE, SALT16, "8029485d1114081090d34655150a2372670bfe1ad88a3e8206a18be90627bc6c"),
    (16, 32, 1, 1, 32, b"password", SALT8, "100895723e5e78604e9506440ab7889b6e18633f9f026abd9093d5761ef2afc9"),
    # The same sweep for version 0x13.
    (19, 32, 3, 4, 32, b"password", SALT16, "803c582b3c99a567e01b2df83cf55c4b32040cd8511aed25f051502d81ee43b2"),
    (19, 8, 1, 1, 32, b"password", SALT16, "3a008963c65f7ffa7331a90babd1fd17ea9f03bd05356b857ceb43f7b7080adc"),
    (19, 8, 3, 1, 32, b"password", SALT16, "1ba4bb719f2afd88ee1ab71d82195effd1dcf8167811fd44c1ad63574021b88c"),
    (19, 32, 2, 2, 4, b"password", SALT16, "86db8ca0"),
    (19, 32, 2, 2, 16, b"password", SALT16, "47da926cf530c8a15ef5a7a1a3929429"),
    (19, 32, 2, 2, 24, b"password", SALT16, "d31276b8c8730e5477d8b93a0328367b8ccd8630642eb88f"),
    (19, 32, 2, 2, 48, b"password", SALT16, "af3a9e51e4edd30043b3ca33affab5f654655f596412e476e5fc829747e736e946d814ef1dd50a5145d849b00e72d6d0"),
    (19, 32, 2, 2, 64, b"password", SALT16, "6c1a88b82257dfd11150f04f1f0dd95fcdf9ba444c3722326f44794cfa5be3d05d2db8da35a972c3f55bcccaa7e3cb4128b8aa4efc7adde4de126410cb54d5a8"),
    (19, 9, 1, 1, 32, b"password", SALT16, "5e90d28b3c5e12215f63bfa67972aa193b6e6f26d16f76138e6cf88fca8b319a"),
    (19, 23, 1, 2, 32, b"password", SALT16, "c6b9e3fd698c769cdc7f35e86f790151a4264ca46ce6079bfbb0799ac2b13fa8"),
    (19, 47, 2, 4, 32, b"password", SALT16, "99f1b2be1d43c766bf7951e26b62382531983bfeca146f4e366d9a6f02eeb852"),
    (19, 100, 2, 3, 32, b"password", SALT16, "da9ccc68d289d072ff372a5b433c21c1d657c4c6c1325e567e6faa6642bc8daf"),
    (19, 256, 1, 32, 32, b"password", SALT16, "3779a3a8ecd6e0b038ffa67eba4dcc3478b4a174a3ec58a1ff446a346188566a"),
    (19, 32, 2, 1, 32, b"", SALT16, "3f20ab6bc39a3114b94194b60cdcba478dd945dd372e3798a9c081135e7b5d0e"),
    (19, 32, 2, 2, 32, UNICODE, SALT16, "8a297c4891a4d871087c2a07c7de494d0464bc19eefdfd43b30f18d3cc0fe962"),
    (19, 32, 1, 1, 32, b"password", SALT8, "301a8fbb4c595c521e6752c989a952d47e1ecd063d89eebcf6887288675b54c8"),
]


class TestCrossCheckVectors:
    @pytest.mark.parametrize(
        ("version", "memory_kib", "iterations", "parallelism", "out_len", "password", "salt", "tag_hex"),
        CROSS_CHECK_VECTORS,
    )
    def test_matches_reference_library(
        self, version, memory_kib, iterations, parallelism, out_len, password, salt, tag_hex
    ):
        tag = argon2id_kdf(
            password,
            memory_kib=memory_kib,
            iterations=iterations,
            parallelism=parallelism,
            salt=salt,
            version=version,
            out_len=out_len,
        )
        assert tag.hex() == tag_hex


def test_hashcat_example_parses():
    params = parse_argon2id(HASHCAT_EXAMPLE)
    assert params == Argon2Params(
        memory_kib=65536,
        iterations=3,
        parallelism=1,
        version=19,
        salt=unb64("FBMjI4RJBhIykCgol1KEJA"),
        tag=unb64("2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU"),
    )
    assert len(params.salt) == 16
    assert len(params.tag) == 32


# (m KiB, t, p, version, extras) for hash -> parse -> verify round trips.
# m=8 only admits p=1, since the memory must hold at least 8*p blocks.
ROUND_TRIP_CASES = [
    (memory_kib, iterations, parallelism, version, extras)
    for memory_kib, lane_counts in ((8, (1,)), (32, (1, 2, 3, 4)), (64, (1, 4)))
    for iterations in (1, 3)
    for parallelism in lane_counts
    for version in (16, 19)
    for extras in ((), (KEY, DATA))
]


def round_trip_id(case):
    memory_kib, iterations, parallelism, version, extras = case
    return f"m{memory_kib}-t{iterations}-p{parallelism}-v{version}-" + (
        "keydata" if extras else "plain"
    )


class TestRoundTrips:
    @pytest.mark.parametrize("case", ROUND_TRIP_CASES, ids=round_trip_id)
    def test_hash_parse_verify(self, case):
        memory_kib, iterations, parallelism, version, extras = case
        key, data = extras or (b"", b"")
        # Non-ASCII, with inner whitespace: encoded as UTF-8 and never trimmed.
        password = "p\u00e4ssw\u00f6rd \u2713"
        stored = argon2id_hash(
            password,
            SALT16,
            memory_kib=memory_kib,
            iterations=iterations,
            parallelism=parallelism,
            version=version,
            key=key,
            data=data,
        )
        params = parse_argon2id(stored)
        assert params == Argon2Params(
            memory_kib=memory_kib,
            iterations=iterations,
            parallelism=parallelism,
            version=version,
            salt=SALT16,
            tag=unb64(stored.rsplit("$", 1)[1]),
            key=key,
            data=data,
        )
        assert len(params.tag) == 32
        assert argon2id_verify(password, params) is True

    @pytest.mark.parametrize("out_len", (4, 16, 64))
    def test_other_tag_lengths_round_trip(self, out_len):
        stored = argon2id_hash(
            "password", SALT16, memory_kib=32, iterations=1, parallelism=1, out_len=out_len
        )
        params = parse_argon2id(stored)
        assert len(params.tag) == out_len
        assert argon2id_verify("password", params) is True

    def test_empty_password_round_trip(self):
        stored = argon2id_hash("", SALT8, memory_kib=32, iterations=1, parallelism=1)
        assert argon2id_verify("", parse_argon2id(stored)) is True
        assert argon2id_verify("x", parse_argon2id(stored)) is False

    def test_wrong_password_and_tampered_parameters_fail(self):
        stored = argon2id_hash(
            "hashcat", SALT16, memory_kib=32, iterations=1, parallelism=2, version=16,
            key=KEY, data=DATA,
        )
        params = parse_argon2id(stored)
        assert argon2id_verify("hashcat", params) is True
        assert argon2id_verify("monkey", params) is False
        assert argon2id_verify("hashcat", replace(params, key=b"")) is False
        assert argon2id_verify("hashcat", replace(params, data=b"")) is False
        assert argon2id_verify("hashcat", replace(params, version=19)) is False
        assert argon2id_verify("hashcat", replace(params, iterations=2)) is False
        assert argon2id_verify("hashcat", replace(params, parallelism=1)) is False


class TestHashEncoding:
    def test_str_and_bytes_passwords_encode_identically(self):
        assert argon2id_hash("password", SALT8, memory_kib=32, iterations=1, parallelism=1) == (
            argon2id_hash(b"password", SALT8, memory_kib=32, iterations=1, parallelism=1)
        )

    def test_kat_inputs_encode_to_the_phc_shape(self):
        stored = argon2id_hash(
            KAT_PASSWORD, KAT_SALT, memory_kib=32, iterations=3, parallelism=4,
            key=KEY, data=DATA,
        )
        assert stored == (
            "$argon2id$v=19$m=32,t=3,p=4"
            f",key={b64(KEY)},data={b64(DATA)}${b64(KAT_SALT)}${b64(bytes.fromhex(KAT_TAG[19]))}"
        )
        assert argon2id_verify("\x01" * 32, parse_argon2id(stored)) is True

    def test_verify_compares_through_hmac_compare_digest(self, monkeypatch):
        seen = []
        real = hmac.compare_digest

        def spy(left, right):
            seen.append((left, right))
            return real(left, right)

        monkeypatch.setattr(hmac, "compare_digest", spy)
        params = parse_argon2id(
            argon2id_hash("password", SALT8, memory_kib=32, iterations=1, parallelism=1)
        )
        assert argon2id_verify("password", params) is True
        assert argon2id_verify("monkey", params) is False
        monkey_tag = argon2id_kdf(
            b"monkey", memory_kib=32, iterations=1, parallelism=1, salt=SALT8
        )
        assert seen == [(params.tag, params.tag), (monkey_tag, params.tag)]

    def test_kdf_accepts_bytes_like_password(self):
        assert argon2id_kdf(
            bytearray(b"password"), memory_kib=32, iterations=1, parallelism=1, salt=SALT8
        ) == argon2id_kdf(
            b"password", memory_kib=32, iterations=1, parallelism=1, salt=SALT8
        )


# The KAT tag belongs to the KAT salt, so VALID carries that salt.
SALT_B64 = b64(KAT_SALT)
TAG_B64 = b64(bytes.fromhex(KAT_TAG[19]))
KEY_B64 = b64(KEY)
DATA_B64 = b64(DATA)
# The official known-answer inputs as a PHC string.
VALID = f"$argon2id$v=19$m=32,t=3,p=4,key={KEY_B64},data={DATA_B64}${SALT_B64}${TAG_B64}"
# Rejection reasons, worded as contracts/formats.md §4 requires.
SHAPE = "expected the shape $argon2id$v=<version>$m=<m>,t=<t>,p=<p>$<salt>$<tag>"
VARIANT = "only the Argon2id variant is supported"
BASE64 = "a base64 field is not valid"
VERSION = "the version must be 16 or 19"
ITERATIONS = "the iteration count must be at least 1"
PARALLELISM = "the parallelism must be between 1 and 32"
SALT_SHORT = "the salt must be at least 8 bytes"
TAG_RANGE = "the tag must be 4-64 bytes"


def variant(old, new):
    """Return VALID with its single occurrence of ``old`` replaced by ``new``."""
    assert VALID.count(old) == 1
    return VALID.replace(old, new)


REJECTED = [
    # Not an Argon2id string at all.
    ("", SHAPE),
    ("argon2id$v=19$m=32,t=3,p=4$salt$tag", SHAPE),
    (" $argon2id$v=19$m=32,t=3,p=4$salt$tag", SHAPE),
    ("$argon2$v=19$m=32,t=3,p=4$salt$tag", VARIANT),
    ("$argon2i$v=19$m=32,t=3,p=4$salt$tag", VARIANT),
    ("$2a$05$abcdefghijklmnopqrstuu", SHAPE),
    ("$ARGON2ID$v=19$m=32,t=3,p=4$salt$tag", VARIANT),
    # Too few or too many fields.
    (VALID.rsplit("$", 1)[0], SHAPE),
    (VALID + "$extra", SHAPE),
    # Trailing garbage lands in the tag field and spoils its base64.
    (VALID + " ", BASE64),
    (VALID + "\n", BASE64),
    (VALID + "xA", BASE64),
    # Version.
    (variant("v=19", "v=18"), VERSION),
    (variant("v=19", "v=13"), VERSION),
    (variant("v=19", "v=0x13"), SHAPE),
    (variant("v=19", "v=019"), SHAPE),
    (variant("v=19", "v="), SHAPE),
    (variant("v=19", "v=19 "), SHAPE),
    (variant("v=19", "V=19"), SHAPE),
    (variant("v=19", "x=19"), SHAPE),
    # Iterations.
    (variant("t=3", "t=0"), ITERATIONS),
    (variant("t=3", "t=-1"), SHAPE),
    (variant("t=3", "t=+3"), SHAPE),
    (variant("t=3", "t= 3"), SHAPE),
    (variant("t=3", "t="), SHAPE),
    (variant("t=3", "t=4294967296"), SHAPE),
    # Parallelism.
    (variant("p=4", "p=33"), PARALLELISM),
    (variant("p=4", "p=0"), PARALLELISM),
    (variant("p=4", "p=10000000000"), SHAPE),
    # Memory cost.
    (variant("m=32", "m=31"), "the memory must be at least 32 KiB"),
    (variant("m=32", "m=0"), "the memory must be at least 32 KiB"),
    (variant("m=32,t=3,p=4", "m=8,t=3,p=2"), "the memory must be at least 16 KiB"),
    (variant("m=32", "m=1048577"), "the memory 1048577 KiB is above the 1048576 KiB limit"),
    (variant("m=32", "m=9999999999"), "the memory 9999999999 KiB is above the 1048576 KiB limit"),
    # Salt and tag lengths.
    (variant(SALT_B64, b64(b"1234567")), SALT_SHORT),
    (variant("$" + SALT_B64 + "$", "$$"), BASE64),
    (variant(TAG_B64, b64(b"\x00" * 3)), TAG_RANGE),
    (variant(TAG_B64, b64(b"\x00" * 65)), TAG_RANGE),
    (variant(TAG_B64, ""), BASE64),
    # Base64: other alphabets, padding, impossible lengths, non-zero trailing bits.
    (variant(SALT_B64, "-" + SALT_B64[1:]), BASE64),
    (variant(SALT_B64, "_" + SALT_B64[1:]), BASE64),
    (variant(SALT_B64, SALT_B64 + "=="), BASE64),
    (variant(SALT_B64, SALT_B64 + "AAA"), BASE64),
    (variant(SALT_B64, SALT_B64[:-1] + "x"), BASE64),
    (variant(TAG_B64, TAG_B64 + "="), BASE64),
    (variant("key=" + KEY_B64, "key=" + KEY_B64 + "="), BASE64),
    (variant("key=" + KEY_B64, "key="), BASE64),
    (variant("data=" + DATA_B64, "data=" + DATA_B64 + "!"), BASE64),
    # Cost field structure: required, ordered, known, unique names.
    (variant("m=32,t=3,p=4", "m=32,t=3"), SHAPE),
    (variant("m=32,t=3,p=4", "t=3,m=32,p=4"), SHAPE),
    (variant("p=4", "p=4,x=1"), SHAPE),
    (variant("p=4", "p=4,p=4"), SHAPE),
    (variant("key=" + KEY_B64 + ",data=" + DATA_B64, "data=" + DATA_B64 + ",key=" + KEY_B64), SHAPE),
    (variant("key=", "keyid="), SHAPE),
    (variant("p=4", "p4"), SHAPE),
    (variant(DATA_B64, DATA_B64 + ","), SHAPE),
    (variant("m=32", "m=032"), SHAPE),
    (variant("m=32", "m="), SHAPE),
    (variant("m=32", "m=1_000"), SHAPE),
]


class TestParsing:
    def test_accepts_hash_with_key_and_data(self):
        params = parse_argon2id(VALID)
        assert params == Argon2Params(
            memory_kib=32,
            iterations=3,
            parallelism=4,
            version=19,
            salt=KAT_SALT,
            tag=bytes.fromhex(KAT_TAG[19]),
            key=KEY,
            data=DATA,
        )
        assert argon2id_verify("\x01" * 32, params) is True

    def test_accepts_key_alone(self):
        params = parse_argon2id(variant(",data=" + DATA_B64, ""))
        assert (params.key, params.data) == (KEY, b"")
        assert argon2id_verify("\x01" * 32, params) is False

    def test_accepts_data_alone(self):
        params = parse_argon2id(variant("key=" + KEY_B64 + ",", ""))
        assert (params.key, params.data) == (b"", DATA)
        assert argon2id_verify("\x01" * 32, params) is False

    @pytest.mark.parametrize(
        ("stored", "expected"),
        [
            ("$argon2id$v=16$m=8,t=1,p=1$" + b64(SALT8) + "$" + b64(b"\x00" * 4), (8, 1, 1, 16, 4)),
            ("$argon2id$v=19$m=1048576,t=1,p=1$" + b64(SALT8) + "$" + b64(b"\x00" * 64), (1048576, 1, 1, 19, 64)),
            ("$argon2id$v=19$m=256,t=1,p=32$" + b64(SALT8) + "$" + b64(b"\x00" * 32), (256, 1, 32, 19, 32)),
            ("$argon2id$v=16$m=250,t=2,p=1$" + b64(SALT8) + "$" + b64(b"\x00" * 32), (250, 2, 1, 16, 32)),
            ("$argon2id$v=19$m=1048576,t=4294967295,p=4$" + b64(SALT8) + "$" + b64(b"\x00" * 32), (1048576, 4294967295, 4, 19, 32)),
        ],
    )
    def test_accepts_boundary_costs(self, stored, expected):
        params = parse_argon2id(stored)
        assert (
            params.memory_kib,
            params.iterations,
            params.parallelism,
            params.version,
            len(params.tag),
        ) == expected

    def test_params_are_frozen_and_hashable(self):
        params = parse_argon2id(HASHCAT_EXAMPLE)
        with pytest.raises(AttributeError):
            params.iterations = 1
        assert params.key == b"" and params.data == b""
        assert hash(params) == hash(parse_argon2id(HASHCAT_EXAMPLE))

    @pytest.mark.parametrize("variant_name", ("argon2i", "argon2d"))
    def test_other_variants_are_rejected_by_name(self, variant_name):
        with pytest.raises(Argon2FormatError, match=VARIANT):
            parse_argon2id(VALID.replace("$argon2id$", "$" + variant_name + "$"))

    @pytest.mark.parametrize(
        ("stored", "match"), REJECTED, ids=[f"{match[:24]}-{index}" for index, (_, match) in enumerate(REJECTED)]
    )
    def test_rejects_malformed_strings(self, stored, match):
        # ``match`` is a regex; the messages carry literal '$' anchors.
        with pytest.raises(Argon2FormatError, match=re.escape(match)):
            parse_argon2id(stored)


class TestKdfValidation:
    @pytest.mark.parametrize(
        ("kwargs", "match"),
        [
            ({"memory_kib": 7}, "the memory must be at least 8 KiB"),
            ({"memory_kib": 1048577}, "the memory 1048577 KiB is above the 1048576 KiB limit"),
            ({"iterations": 0}, ITERATIONS),
            ({"parallelism": 0}, PARALLELISM),
            ({"parallelism": 33}, PARALLELISM),
            ({"version": 18}, VERSION),
            ({"out_len": 3}, TAG_RANGE),
            ({"out_len": 65}, TAG_RANGE),
        ],
    )
    def test_kdf_rejects_unsupported_parameters(self, kwargs, match):
        arguments = {"memory_kib": 32, "iterations": 1, "parallelism": 1, "salt": SALT8, **kwargs}
        with pytest.raises(Argon2FormatError, match=match):
            argon2id_kdf(b"password", **arguments)

    def test_kdf_rejects_short_salt(self):
        with pytest.raises(Argon2FormatError, match=SALT_SHORT):
            argon2id_kdf(b"password", memory_kib=32, iterations=1, parallelism=1, salt=b"1234567")

    def test_hash_rejects_unsupported_parameters(self):
        with pytest.raises(Argon2FormatError, match="above the 1048576 KiB limit"):
            argon2id_hash("password", SALT8, memory_kib=1048577, iterations=1, parallelism=1)
        with pytest.raises(Argon2FormatError, match=SALT_SHORT):
            argon2id_hash("password", b"short", memory_kib=32, iterations=1, parallelism=1)

    def test_verify_rejects_unsupported_parameters(self):
        params = replace(parse_argon2id(HASHCAT_EXAMPLE), parallelism=0)
        with pytest.raises(Argon2FormatError, match=PARALLELISM):
            argon2id_verify("hashcat", params)

    def test_format_error_is_a_value_error(self):
        assert issubclass(Argon2FormatError, ValueError)


@pytest.mark.skipif(
    not SLOW_VECTORS,
    reason="pure-Python Argon2id at m=65536 takes about a minute per candidate; "
    "set HASHCRACK_SLOW_VECTORS=1 to run",
)
class TestHashcatExample:
    def test_hashcat_example_hash(self):
        # hashcat mode 34000 example (plaintext "hashcat").
        params = parse_argon2id(HASHCAT_EXAMPLE)
        assert argon2id_verify("hashcat", params) is True
        assert argon2id_verify("monkey", params) is False
