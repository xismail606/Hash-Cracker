"""yescrypt tests: the reference's known-answer vectors and ``$y$`` strings, and hashcat's example.

``KNOWN_ANSWER_LINES`` and ``OFFICIAL_HASHES`` are copied verbatim from ``TESTS-OK`` in the
yescrypt reference repository (https://github.com/openwall/yescrypt).
"""

import os
import re
from dataclasses import FrozenInstanceError

import pytest

from hash_cracker.yescrypt import (
    YESCRYPT_DEFAULTS,
    YESCRYPT_RW,
    YESCRYPT_WORM,
    YescryptFormatError,
    YescryptParams,
    _encode64,
    _encode_params,
    parse_yescrypt,
    yescrypt_hash,
    yescrypt_kdf,
    yescrypt_verify,
)

# hashcat mode 36100: plaintext "hashcat" under the default libxcrypt setting (N=4096, r=32).
HASHCAT_EXAMPLE = "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD"
HASHCAT_SALT = "oJqQoBLMgF5"  # the base-64 of b"testsalt"
HASHCAT_DIGEST = "77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD"

SALT = bytes(range(16))

# The 25 yescrypt known-answer lines of TESTS-OK, verbatim.  Each is
#   yescrypt("<password>", "<salt>", flags, N, r, p, t, NROM) = <digest>
# with NROM = 0; the shorter digests are prefixes of the longer ones (a smaller out_len).
KNOWN_ANSWER_LINES = """\
yescrypt("", "", 0, 16, 1, 1, 0, 0) = 77 d6 57 62 38 65 7b 20 3b 19 ca 42 c1 8a 04 97 f1 6b 48 44 e3 07 4a e8 df df fa 3f ed e2 14 42 fc d0 06 9d ed 09 48 f8 32 6a 75 3a 0f c8 1f 17 e8 d3 e0 fb 2e 0d 36 28 cf 35 e2 0c 38 d1 89 06
yescrypt("", "", 0, 16, 1, 1, 0, 0) = 77 d6 57 62 38 65 7b 20
yescrypt("", "", 0, 4, 1, 1, 0, 0) = ef ad 0c 23 31 4c b5 72 bc 3c fb 15 43 da 42 f8 a8 b0 73 00 4c 86 6b 64 ab 50 55 a4 f0 9f a5 f5 71 14 2e bf e7 e0 5a 3b 92 c4 32 f3 1d ea 95 ad 5f 9c 85 4b 64 56 46 2f 4b d0 f7 32 b7 cd c5 49
yescrypt("", "", 1, 4, 1, 1, 0, 0) = 85 dd a4 8c 9e c9 de 2f 7f 1a e8 b4 df ed a5 1f 8b 6d 56 f3 08 1b e1 a7 c0 83 3b a2 71 9a 36 ab 02 88 5d ae 36 55 7d 34 26 86 b1 7b a7 5f 2c 21 77 92 de 09 70 ab 1d 07 a9 c7 50 93 6d 31 42 6f
yescrypt("", "", 1, 4, 1, 1, 0, 0) = 85 dd a4 8c 9e c9 de 2f
yescrypt("", "", 1, 4, 1, 1, 1, 0) = 4b aa 8c d8 60 8b a9 1f 3e 34 39 d9 ec 4f ae 8f 9f c0 92 d9 ca 22 b7 37 7e 31 ae 5b 9a d7 87 7c 11 68 69 11 62 dd 0e 5e f0 49 e5 70 65 0c be d4 38 4a d6 05 34 fb 0c be d1 9f f3 f0 33 c9 4b 0c
yescrypt("", "", 1, 4, 1, 1, 2, 0) = e6 e8 bb a0 9b 64 12 ff b0 b3 cc 35 e3 7d 0b 78 2a 47 fb aa dc 57 a0 76 d7 c6 cc 2e 70 91 9a 1b 8d 47 38 c4 f8 33 55 69 07 42 d9 be d7 1c 3b 8f b0 d7 eb 08 6a b1 34 c5 e5 57 07 c2 c1 3c 75 ef
yescrypt("", "", 1, 4, 1, 1, 3, 0) = ac d9 a4 20 1c f4 a4 76 ec f7 ba a6 11 3d 86 fb 65 cd 07 10 2b 40 04 e4 f9 d9 9c d3 42 55 a1 08 99 7d 70 ae 0a 64 bf 0a 4d 96 c1 73 ab f8 82 79 c1 a9 4a d9 bd f1 68 ed fb bd 90 f6 6e d5 c8 0d
yescrypt("", "", 1, 4, 1, 1, 3, 0) = ac d9 a4 20 1c f4 a4 76 ec f7 ba a6 11 3d 86 fb 65 cd 07 10 2b 40 04 e4 f9 d9 9c d3 42 55 a1 08 99
yescrypt("", "", 1, 4, 1, 1, 3, 0) = ac d9 a4 20 1c f4 a4 76 ec f7 ba a6 11 3d 86 fb 65 cd 07 10 2b 40 04 e4 f9 d9 9c d3 42 55 a1 08
yescrypt("", "", 1, 4, 1, 1, 3, 0) = ac d9 a4 20 1c f4 a4 76 ec f7 ba a6 11 3d 86 fb 65 cd 07 10 2b 40 04 e4 f9 d9 9c d3 42 55 a1
yescrypt("", "", 1, 4, 1, 1, 3, 0) = ac
yescrypt("", "", 182, 4, 1, 1, 0, 0) = 0c d5 af 76 eb 24 1d f8 11 9a 9a 12 2a e3 69 20 bc c7 f4 14 b9 c0 d5 8f 45 00 80 60 da de 46 b0 c8 09 22 bd cc 16 a3 ab 5d 20 1d 4c 61 40 c6 71 be 1f 75 27 2c a9 04 73 9d 5a d1 ff 67 2b 0c 21
yescrypt("", "", 182, 4, 1, 1, 0, 0) = 0c d5 af 76
yescrypt("", "", 182, 4, 1, 1, 1, 0) = 23 b6 ad f0 b6 0c 9a 99 7f 58 58 3d 80 cd a4 8c 63 8c dc 2f 28 9e df 93 a7 08 07 72 5a 0d 35 c4 68 ca 36 2c 55 57 cc 04 b6 81 1e 2e 73 08 41 f5 26 d8 f4 f7 ac fb fa 9e 06 fe 1f 38 3a 71 15 5e
yescrypt("", "", 182, 4, 1, 1, 1, 0) = 23 b6 ad f0 b6 0c 9a 99 7f 58 58 3d 80 cd a4 8c 63 8c dc 2f 28 9e df 93 a7 08 07 72 5a 0d 35 c4 68
yescrypt("", "", 182, 4, 1, 1, 1, 0) = 23 b6 ad f0 b6 0c 9a 99 7f 58 58 3d 80 cd a4 8c 63 8c dc 2f 28 9e df 93 a7 08 07 72 5a 0d 35 c4
yescrypt("", "", 182, 4, 1, 1, 1, 0) = 23 b6 ad f0 b6 0c 9a 99 7f 58 58 3d 80 cd a4 8c 63 8c dc 2f 28 9e df 93 a7 08 07 72 5a 0d 35
yescrypt("", "", 182, 4, 1, 1, 1, 0) = 23
yescrypt("p", "s", 182, 16, 8, 1, 10, 0) = e1 f9 81 73 3a 94 05 2f cd 7a cb 14 05 df 0b bd e8 e4 99 b6 a1 33 1b 77 59 09 b4 8c 2f 51 6c 40 dc c8 30 16 35 b7 23 7b
yescrypt("p", "s", 1, 16, 8, 1, 10, 0) = 9e 7a 40 97 64 42 84 cf 3b 73 b6 04 50 ff 23 0c dc b6 b1 b1 9b 15 09 ee b4 82 f6 96 c4 f1 c7 05 c0 0f 74 02 16 18 3a 12
yescrypt("p", "s", 182, 16, 8, 1, 0, 0) = c8 c7 ff 11 22 b0 b2 91 c3 f2 60 89 48 78 2c d6 89 cc 45 57 90 17 aa a5 ff 8b aa 74 a6 32 ec 99 c3 d6 69 30 fb 20 23 bb
yescrypt("p", "s", 1, 16, 8, 1, 0, 0) = 9d d6 36 c2 d0 bb 92 34 52 86 ef da f8 a6 8c fc 1b 4f fd c4 b1 ad ac cc 7d 86 4b 9a 67 87 b8 5d 6a e0 f5 28 0d a8 88 9f
yescrypt("p", "s", 182, 16, 8, 1, 0, 0) = c8 c7 ff 11 22 b0 b2 91 c3 f2 60 89 48 78 2c d6 89 cc 45 57 90 17 aa a5 ff 8b aa 74 a6 32 ec 99
yescrypt("p", "s", 182, 16, 8, 1, 0, 0) = c8 c7 ff 11 22 b0 b2 91
"""

_KAT_LINE = re.compile(
    r'yescrypt\("(?P<password>[^"]*)", "(?P<salt>[^"]*)", (?P<flags>\d+), (?P<n>\d+), '
    r"(?P<r>\d+), (?P<p>\d+), (?P<t>\d+), (?P<nrom>\d+)\) = (?P<digest>[0-9a-f ]+)"
)


def _known_answers():
    """(password, salt, flags, N, r, p, t, digest) for every known-answer line above."""
    cases = []
    for line in KNOWN_ANSWER_LINES.splitlines():
        match = _KAT_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"corrupt known-answer line: {line!r}")
        fields = match.groupdict()
        cases.append(
            (
                fields["password"].encode(),
                fields["salt"].encode(),
                int(fields["flags"]),
                int(fields["n"]),
                int(fields["r"]),
                int(fields["p"]),
                int(fields["t"]),
                bytes.fromhex(fields["digest"]),
            )
        )
    return cases


KNOWN_ANSWERS = [
    pytest.param(
        *case,
        id=f"flags={case[2]} N={case[3]} r={case[4]} p={case[5]} t={case[6]} out={len(case[7])}",
    )
    for case in _known_answers()
]

# ``$y$`` strings from TESTS-OK, each with the parameters it must decode to:
# (hash, (flags, N, r, p, t)).  Their salts are successively shorter prefixes of one value.
OFFICIAL_BASE_SALT = b"WZaPV7LSUEKMo34."
OFFICIAL_HASHES = [
    (
        "$y$jD5.7$LdJMENpBABJJ3hIHjB1Bi.$HboGM6qPrsK.StKYGt6KErmUYtioHreJd98oIugoNB6",
        (182, 65536, 8, 11, 0),
    ),
    (
        "$y$jC4$LdJMENpBABJJ3hIHjB1B$jVg4HoqqpbmQv/NCpin.QCMagJ8o4QX7lXdzvVV0xFC",
        (182, 32768, 7, 1, 0),
    ),
    (
        "$y$/B3.6$LdJMENpBABJJ3hIHjB1$h8sE4hJo.BsdlfJr0.d8bNJNPZymH7Y3kLj4aY1Rfc8",
        (1, 16384, 6, 10, 0),
    ),
    (
        "$y$/A2$LdJMENpBABJJ3hIHj/$5IEld1eWdmh5lylrqHLF5dvA3ISpimEM9J1Dd05n/.3",
        (1, 8192, 5, 1, 0),
    ),
    (
        "$y$j91.5$LdJMENpBABJJ3hIH$ebKnn23URD5vyLgF9cP2EvVosrUXf7UErGRV0KmC6e6",
        (182, 4096, 4, 9, 0),
    ),
    (
        "$y$j80$LdJMENpBABJJ3h2$ysXVVJwuaVlI1BWoEKt/Bz3WNDDmdOWz/8KTQaHL1cC",
        (182, 2048, 3, 1, 0),
    ),
    (
        "$y$/7/.4$LdJMENpBABJJ3/$lXHleh7bIZMGNtJVxGVrsIWkEIXfBedlfPui/PITflC",
        (1, 1024, 2, 8, 0),
    ),
    (
        "$y$/6.$LdJMENpBABJJ$zQITmYSih5.CTY47x0IuE4wl.b3HzYGKKCSggakaQ22",
        (1, 512, 1, 1, 0),
    ),
    (
        "$y$j5..3$LdJMENpBAB3$xi27PTUNd8NsChHeLOz85JFnUOyibRHkWzprowRlR5/",
        (182, 256, 1, 7, 0),
    ),
    (
        "$y$j4/$LdJMENpBA/$tHlkpTQ8V/eEnTVau1uW36T97LIXlfPrEzdeV5SE5K7",
        (182, 128, 2, 1, 0),
    ),
    (
        "$y$/3..2$LdJMENpB$tNczXFuNUd3HMqypStCRsEaL4e4KF7ZYLBe8Hbeg0B7",
        (1, 64, 1, 6, 0),
    ),
    (
        "$y$/2/$LdJMEN3$RRorHhfsw1/P/WR6Aurg4U72e9Q7qt9vFPURdyfiqK8",
        (1, 32, 2, 1, 0),
    ),
    (
        "$y$j2..1$LdJME/$iLEt6kuTwHch6XdCxtTHfsQzYwWFmpUwgl6Ax8RH4d1",
        (182, 32, 1, 5, 0),
    ),
    (
        "$y$j0/$LdJM$k7BXzSDuoGHW56SY3HxROCiA0gWRscZe2aA0q5oHPM0",
        (182, 8, 2, 1, 0),
    ),
    (
        "$y$//..0$Ld3$6BJXezMFxaMiO5wsuoEmztvtCs/79085dZO56ADlV5B",
        (1, 4, 1, 4, 0),
    ),
    (
        "$y$///$L/$Rrrkp6OVljrIk0kcwkCDhAiHJiSthh3cKeIGHUW7Z0C",
        (1, 4, 2, 1, 0),
    ),
    (
        "$y$j1../$LdJMENpBABJJ3hIHjB1Bi.$L8OQFc8mxJPd7CpUFgkS7KqJM2I9jGXu3BdqX2D.647",
        (182, 16, 1, 3, 0),
    ),
    (
        "$y$j//$LdJMENpBABJJ3hIHjB1B$U8a2MaK.yesqWySK8Owk6PWeWmp/XuagMbpP45q1/q1",
        (182, 4, 2, 1, 0),
    ),
]

# Small settings the reference accepts: (N, r, p, t, flags) for N in 2, 4, 16, r in 1, 2, 8,
# p in 1, 2, t in 0..2 and both flag sets.  It refuses N = 1 (see UNSUPPORTED_PARAMETERS)
# and RW mode with N / p <= 1, i.e. N = 2 with p = 2.
ROUND_TRIPS = [
    (n, r, p, t, flags)
    for n in (2, 4, 16)
    for r in (1, 2, 8)
    for p in (1, 2)
    for t in (0, 1, 2)
    for flags in (YESCRYPT_WORM, YESCRYPT_DEFAULTS)
    if flags == YESCRYPT_WORM or n // p > 1
]


def _hash(params="j9T", salt=HASHCAT_SALT, digest=HASHCAT_DIGEST):
    """Build a ``$y$`` string around a parameters field, with a valid salt and digest."""
    return f"$y${params}${salt}${digest}"


# (N, r, p, t, flags, parameters field).  The first five rows are fields of the official
# strings above.  The last two carry a t, which none of them does: they were derived by
# hand from yescrypt_encode_params_r(), where "have" is stored like every other field,
# with its minimum (1) subtracted.
PARAMETER_FIELDS = [
    (4, 2, 1, 0, YESCRYPT_DEFAULTS, "j//"),
    (16, 1, 3, 0, YESCRYPT_DEFAULTS, "j1../"),
    (32, 1, 5, 0, YESCRYPT_DEFAULTS, "j2..1"),
    (4, 1, 4, 0, YESCRYPT_WORM, "//..0"),
    (4, 2, 1, 0, YESCRYPT_WORM, "///"),
    (4, 2, 1, 1, YESCRYPT_DEFAULTS, "j///."),
    (16, 1, 3, 1, YESCRYPT_DEFAULTS, "j1.0/."),
]

# (label, stored hash, regular expression the error message must match).  Parameters
# fields are written as the reference encodes them: the flavour first ("j" = the default
# RW flags, "/" = YESCRYPT_WORM, "." = classic scrypt), then N_log2, r and optionally
# "have", p, t.
MALFORMED_HASHES = [
    ("empty", "", "must start with"),
    (
        "bcrypt-hash",
        "$2b$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou",
        "must start with",
    ),
    (
        "other-reference-flavour",
        "$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D",
        "must start with",
    ),
    ("no-leading-dollar", "j9T$" + HASHCAT_SALT, "must start with"),
    ("leading-space", " " + HASHCAT_EXAMPLE, "must start with"),
    ("prefix-only", "$y", "must start with"),
    (
        "trailing-newline",
        HASHCAT_EXAMPLE + "\n",
        r"invalid character '\\n' in the yescrypt digest",
    ),
    ("no-digest", "$y$j9T$" + HASHCAT_SALT, "must have the form"),
    ("extra-field", HASHCAT_EXAMPLE + "$extra", "must have the form"),
    (
        "params-field-truncated",
        "$y$j9$" + HASHCAT_SALT + "$" + HASHCAT_DIGEST,
        "parameters field is truncated",
    ),
    ("trailing-junk-in-params", _hash("j9T.5x"), "unexpected character 'x'"),
    ("bad-char-in-params", _hash("j9T~"), "invalid character '~'"),
    ("flavour-out-of-range", _hash("z/////"), "invalid yescrypt flavour"),
    ("n-log2-too-large", _hash("jz/////"), "N_log2 parameter exceeds 63"),
    ("other-rw-flavour", _hash("i9T"), "unsupported yescrypt flags 178"),
    ("g-parameter", _hash("j9T1."), "hash-upgrade"),
    ("nrom-parameter", _hash("j9T5."), "ROM"),
    ("unknown-have-bits", _hash("j9TD"), "unsupported bits"),
    ("classic-scrypt-with-t", _hash(".///."), "must be 0 for classic scrypt"),
    ("rw-n-equals-2p", _hash("j//./"), "N must be greater than p"),
    ("empty-salt", _hash(salt=""), r"the yescrypt salt must be 1\.\.64 bytes, not 0"),
    (
        "65-byte-salt",
        _hash(salt=_encode64(bytes(65))),
        r"the yescrypt salt must be 1\.\.64 bytes, not 65",
    ),
    ("one-char-salt", _hash(salt="z"), "salt is truncated"),
    ("salt-padding-bits", _hash(salt="zz"), "salt is not canonically encoded"),
    ("plus-in-salt", _hash(salt="oJqQoBLM+F5"), r"invalid character '\+' in the yescrypt salt"),
    (
        "equals-in-salt",
        _hash(salt="oJqQoBLMgF5="),
        "invalid character '=' in the yescrypt salt",
    ),
    ("30-byte-digest", _hash(digest="A" * 40), r"digest must be 32 bytes \(43 characters\)"),
    ("33-byte-digest", _hash(digest="A" * 44), "digest must be 32 bytes .* not 33 bytes"),
    ("64-byte-digest", _hash(digest=_encode64(bytes(64))), "not 64 bytes"),
    ("empty-digest", _hash(digest=""), "digest must be 32 bytes"),
    ("42-char-digest", _hash(digest="A" * 42), "digest is not canonically encoded"),
    (
        "equals-in-digest",
        _hash(digest=HASHCAT_DIGEST[:-1] + "="),
        "invalid character '=' in the yescrypt digest",
    ),
]


def _params(**overrides):
    """Valid default-flag parameters (N=4, r = p = 1, t = 0) with some fields overridden."""
    return dict(n=4, r=1, p=1, t=0, flags=YESCRYPT_DEFAULTS) | overrides


# (label, yescrypt_kdf() keyword arguments, regular expression the error must match).  A
# parsed string can never carry N = 1 or a non-power-of-two N (it stores the log), but
# the KDF must refuse them all the same, and parse_yescrypt() runs these same checks.
UNSUPPORTED_PARAMETERS = [
    ("n-is-1", _params(n=1), "power of two greater than 1"),
    ("n-is-0", _params(n=0), "power of two greater than 1"),
    ("n-is-3", _params(n=3), "power of two greater than 1"),
    ("n-is-12", _params(n=12), "power of two greater than 1"),
    ("r-is-0", _params(r=0), "r and p parameters must be at least 1"),
    ("p-is-0", _params(p=0), "r and p parameters must be at least 1"),
    ("negative-t", _params(t=-1), "must not be negative"),
    ("classic-scrypt-with-t", _params(t=1, flags=0), "must be 0 for classic scrypt"),
    ("rw-n-equals-2p", _params(n=2, p=2), "N must be greater than p"),
    ("r-times-p-too-large", _params(r=1 << 29, p=2, flags=0), r"r \* p must be below 2\^30"),
    ("worm-plus-flavour-bit", _params(flags=YESCRYPT_WORM | 0x004), "unsupported yescrypt flags 5"),
    (
        "other-rw-flavour",
        _params(flags=YESCRYPT_DEFAULTS ^ 0x004),
        "unsupported yescrypt flags 178",
    ),
    ("rw-without-flavour", _params(flags=YESCRYPT_RW), "unsupported yescrypt flags 2"),
    ("private-flag", _params(flags=0x10000000), "unsupported yescrypt flags 268435456"),
    ("negative-flags", _params(flags=-1), "unsupported yescrypt flags -1"),
]


class TestKnownAnswers:
    """yescrypt_kdf() must reproduce every yescrypt known-answer test of the reference."""

    @pytest.mark.parametrize(
        ("password", "salt", "flags", "n", "r", "p", "t", "digest"), KNOWN_ANSWERS
    )
    def test_official_line(self, password, salt, flags, n, r, p, t, digest):
        out = yescrypt_kdf(password, salt, n=n, r=r, p=p, t=t, flags=flags, out_len=len(digest))
        assert out == digest

    def test_all_25_lines_are_loaded(self):
        assert len(KNOWN_ANSWERS) == 25
        # classic scrypt (flags 0), YESCRYPT_WORM and the default RW flags, which is 182
        assert {case[2] for case in _known_answers()} == {0, YESCRYPT_WORM, YESCRYPT_DEFAULTS}
        assert YESCRYPT_DEFAULTS == 182


class TestOfficialStrings:
    """The ``$y$`` strings printed by the reference's test run must decode and re-encode."""

    @pytest.mark.parametrize(
        ("stored", "expected"),
        OFFICIAL_HASHES,
        ids=[stored.split("$")[2] for stored, _ in OFFICIAL_HASHES],
    )
    def test_decode(self, stored, expected):
        params = parse_yescrypt(stored)
        assert (params.flags, params.n, params.r, params.p, params.t) == expected
        assert params.salt == OFFICIAL_BASE_SALT[: len(params.salt)]
        assert len(params.digest) == 32

    @pytest.mark.parametrize(
        ("stored", "expected"),
        OFFICIAL_HASHES,
        ids=[stored.split("$")[2] for stored, _ in OFFICIAL_HASHES],
    )
    def test_params_and_salt_re_encode_to_the_same_string(self, stored, expected):
        params = parse_yescrypt(stored)
        flags, n, r, p, t = expected
        setting = _encode_params(n, r, p, t, flags) + _encode64(params.salt) + "$"
        assert setting == stored[: stored.rindex("$") + 1]


class TestRoundTrips:
    """What yescrypt_hash() writes, parse_yescrypt() must read back and verify."""

    @pytest.mark.parametrize(("n", "r", "p", "t", "flags"), ROUND_TRIPS)
    def test_hash_parse_verify(self, n, r, p, t, flags):
        stored = yescrypt_hash("p@ssw0rd", SALT, n=n, r=r, p=p, t=t, flags=flags)
        assert stored.count("$") == 4
        params = parse_yescrypt(stored)
        assert (params.n, params.r, params.p, params.t, params.flags) == (n, r, p, t, flags)
        assert params.salt == SALT
        assert len(params.digest) == 32
        assert len(stored.rsplit("$", 1)[1]) == 43
        assert yescrypt_verify("p@ssw0rd", params) is True

    @pytest.mark.parametrize("flags", [YESCRYPT_WORM, YESCRYPT_DEFAULTS])
    def test_wrong_candidates_do_not_verify(self, flags):
        params = parse_yescrypt(yescrypt_hash("hashcat", SALT, n=4, r=2, p=2, t=1, flags=flags))
        for wrong in ("monkey", "hashcat ", " hashcat", "Hashcat", "hashca", ""):
            assert yescrypt_verify(wrong, params) is False
        assert yescrypt_verify("hashcat", params) is True

    def test_str_passwords_are_utf8_encoded(self):
        from_bytes = yescrypt_hash("pässwörd".encode(), SALT, n=4, r=1)
        from_text = yescrypt_hash("pässwörd", SALT, n=4, r=1)
        assert from_bytes == from_text
        assert yescrypt_verify("pässwörd", parse_yescrypt(from_text)) is True
        assert yescrypt_verify("password", parse_yescrypt(from_text)) is False

    @pytest.mark.parametrize(("n", "r", "p", "t", "flags", "params_field"), PARAMETER_FIELDS)
    def test_parameter_field_matches_the_reference_encoding(
        self, n, r, p, t, flags, params_field
    ):
        stored = yescrypt_hash(b"x", b"testsalt", n=n, r=r, p=p, t=t, flags=flags)
        assert stored.startswith(f"$y${params_field}${HASHCAT_SALT}$")

    def test_defaults_and_digest_assembly(self):
        digest = yescrypt_kdf(b"hashcat", b"testsalt", n=4, r=1, p=1, t=0, flags=YESCRYPT_DEFAULTS)
        stored = yescrypt_hash(b"hashcat", b"testsalt", n=4, r=1)
        assert stored == f"$y$j/.${HASHCAT_SALT}${_encode64(digest)}"
        assert len(yescrypt_kdf(b"hashcat", b"testsalt", n=4, r=1, p=1, t=0, flags=0)) == 32

    @pytest.mark.parametrize("salt_length", [1, 3, 16, 64])
    def test_salt_lengths(self, salt_length):
        salt = bytes(range(salt_length))
        stored = yescrypt_hash(b"x", salt, n=4, r=1)
        assert parse_yescrypt(stored).salt == salt


class TestMalformedHashes:
    """parse_yescrypt() is strict: what it cannot compute must raise, never mis-verify."""

    @pytest.mark.parametrize(
        ("stored", "message"),
        [case[1:] for case in MALFORMED_HASHES],
        ids=[case[0] for case in MALFORMED_HASHES],
    )
    def test_rejected(self, stored, message):
        with pytest.raises(YescryptFormatError, match=message):
            parse_yescrypt(stored)

    @pytest.mark.parametrize("stored", [None, 42, b"$y$j9T$oJqQoBLMgF5$", HASHCAT_EXAMPLE.encode()])
    def test_non_strings_are_rejected(self, stored):
        with pytest.raises(YescryptFormatError, match="must be a str"):
            parse_yescrypt(stored)

    def test_format_error_is_a_value_error(self):
        assert issubclass(YescryptFormatError, ValueError)


class TestMemoryLimit:
    """Parameters that need more than 1 GiB of working memory are refused before any work."""

    def test_over_the_limit_names_both_sizes(self):
        # N = 2**24, r = 1: V is 128 * r * N bytes, plus B, XY and the S-boxes.
        with pytest.raises(
            YescryptFormatError,
            match=r"need 2,147,496,320 bytes of working memory.*1,073,741,824-byte",
        ):
            parse_yescrypt(_hash("jL."))

    @pytest.mark.parametrize("params_field", ["jK.", "/L.", "/K."])
    def test_just_over_the_limit_is_rejected(self, params_field):
        with pytest.raises(YescryptFormatError, match="working memory"):
            parse_yescrypt(_hash(params_field))

    def test_just_under_the_limit_parses(self):
        # N = 2**22, r = 1 with the default flags: 536,883,584 bytes.
        assert parse_yescrypt(_hash("jJ.")).n == 1 << 22

    def test_kdf_refuses_before_allocating(self):
        with pytest.raises(YescryptFormatError, match="working memory"):
            yescrypt_kdf(b"pw", b"salt", n=1 << 24, r=1, p=1, t=0, flags=YESCRYPT_DEFAULTS)


class TestUnsupportedParameters:
    """Parameter sets the reference itself refuses; parse_yescrypt() runs the same checks."""

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [case[1:] for case in UNSUPPORTED_PARAMETERS],
        ids=[case[0] for case in UNSUPPORTED_PARAMETERS],
    )
    def test_kdf_and_hash_reject_them(self, kwargs, message):
        with pytest.raises(YescryptFormatError, match=message):
            yescrypt_kdf(b"pw", b"salt", **kwargs)
        with pytest.raises(YescryptFormatError, match=message):
            yescrypt_hash(b"pw", b"salt", **kwargs)

    def test_verify_rejects_hand_built_params(self):
        bogus = YescryptParams(
            n=3, r=1, p=1, t=0, flags=YESCRYPT_DEFAULTS, salt=b"s", digest=bytes(32)
        )
        with pytest.raises(YescryptFormatError, match="power of two"):
            yescrypt_verify("pw", bogus)

    @pytest.mark.parametrize("salt", [b"", b"x" * 65])
    def test_hash_salt_length(self, salt):
        with pytest.raises(YescryptFormatError, match=r"the yescrypt salt must be 1\.\.64 bytes"):
            yescrypt_hash(b"pw", salt, n=4, r=1)

    @pytest.mark.parametrize("out_len", [0, -1])
    def test_out_len_must_be_positive(self, out_len):
        with pytest.raises(ValueError, match="out_len must be positive"):
            yescrypt_kdf(
                b"pw", b"salt", n=4, r=1, p=1, t=0, flags=YESCRYPT_DEFAULTS, out_len=out_len
            )

    def test_salt_longer_than_64_bytes_is_fine_for_the_kdf_itself(self):
        # The 64-byte cap belongs to the $y$ string format, not to the KDF.
        assert len(yescrypt_kdf(b"pw", b"x" * 100, n=4, r=1, p=1, t=0, flags=0)) == 32


class TestParams:
    def test_hashcat_example_parses_to_the_default_libxcrypt_setting(self):
        params = parse_yescrypt(HASHCAT_EXAMPLE)
        assert params.n == 4096
        assert params.r == 32
        assert params.p == 1
        assert params.t == 0
        assert params.flags == YESCRYPT_DEFAULTS
        assert params.salt == b"testsalt"
        assert len(params.digest) == 32

    def test_params_are_immutable(self):
        params = parse_yescrypt(HASHCAT_EXAMPLE)
        with pytest.raises(FrozenInstanceError):
            params.n = 1


@pytest.mark.skipif(
    os.environ.get("HASHCRACK_SLOW_VECTORS") != "1",
    reason="a pure-Python verification takes seconds; set HASHCRACK_SLOW_VECTORS=1 to run",
)
class TestHashcatExample:
    """hashcat mode 36100 example hash: the only vector here that exercises password pre-hashing."""

    def test_verifies_hashcat_and_rejects_monkey(self):
        params = parse_yescrypt(HASHCAT_EXAMPLE)
        assert yescrypt_verify("hashcat", params) is True
        assert yescrypt_verify("monkey", params) is False
