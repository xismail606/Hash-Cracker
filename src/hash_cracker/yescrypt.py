"""Pure-Python yescrypt, including the ``$y$`` hash strings used in /etc/shadow.

yescrypt is Solar Designer's memory-hard revision of scrypt.  Through libxcrypt
it is the default password hashing scheme on many current Linux distributions,
where a stored hash looks like::

    $y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD

that is ``$y$``, a packed parameter field (flags, N, r and optionally p and t),
the salt and a 32-byte digest, all in crypt(3)'s 64-character alphabet.  This
module verifies such hashes and creates them.

It is a Python port of the reference implementation (``yescrypt-ref.c`` and
``yescrypt-common.c`` from https://github.com/openwall/yescrypt).  Only
PBKDF2-HMAC-SHA256 and HMAC-SHA256 go through ``hashlib``; the Salsa20 cores,
pwxform, the smix loops and the base-64 codec are implemented here.

Supported parameter sets are the ones the reference computes without a ROM:
classic scrypt (flags 0), ``YESCRYPT_WORM`` and the default RW flags
(``YESCRYPT_DEFAULTS``, the only RW flavour the reference accepts).  Rejected
are a ROM (NROM), hash upgrades (g), any other RW flavour, and parameters
whose working memory exceeds 1 GiB.

Validated against the 25 yescrypt known-answer lines of the reference's ``TESTS-OK``
file, the 18 ``$y$`` strings it prints (decoded and re-encoded) and hashcat's
example hash for mode 36100; see ``tests/test_yescrypt.py``.  Pure Python is slow:
one verification in libxcrypt's default setting (N=4096, r=32) took about six
seconds per candidate on the machine this was written on.

Copyright 2009 Colin Percival
Copyright 2013-2018 Alexander Peslyak
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from operator import itemgetter

# Flags from yescrypt.h.  The reference computes only three values: 0 (classic
# scrypt), YESCRYPT_WORM on its own, and YESCRYPT_DEFAULTS, the one RW flavour
# its pwxform is hard-wired for (ROUNDS_6 | GATHER_4 | SIMPLE_2 | SBOX_12K).
YESCRYPT_WORM = 0x001
YESCRYPT_RW = 0x002
YESCRYPT_DEFAULTS = YESCRYPT_RW | 0x004 | 0x010 | 0x020 | 0x080

_MODE_MASK = 0x003
_RW_FLAVOR_MASK = 0x3FC

# pwxform settings are not tunable in the reference: PWXsimple 2, PWXgather 4,
# PWXrounds 6 and Swidth 8 give three S-boxes of 512 64-bit entries per chunk.
_SBOX_BYTES = 3 * (1 << 8) * 2 * 8

_MAX_MEMORY = 1_073_741_824  # 1 GiB of working memory


class YescryptFormatError(ValueError):
    """Raised when a `$y$` hash string is malformed or uses unsupported parameters."""


@dataclass(frozen=True)
class YescryptParams:
    """Decoded parameters of a ``$y$`` hash: N (``n``), r, p, t, flags, salt and digest."""

    n: int  # N, block count
    r: int
    p: int
    t: int
    flags: int
    salt: bytes
    digest: bytes


# --- $y$ string codec ---------------------------------------------------


_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_ATOI64 = {char: value for value, char in enumerate(_ITOA64)}


def _encode64(data: bytes) -> str:
    """encode64(): 6 bits per character, least significant group first."""
    chars = []
    for offset in range(0, len(data), 3):
        chunk = data[offset:offset + 3]
        value = int.from_bytes(chunk, "little")
        for _ in range((len(chunk) * 8 + 5) // 6):
            chars.append(_ITOA64[value & 0x3F])
            value >>= 6
    return "".join(chars)


def _decode64(text: str, field: str) -> bytes:
    """decode64() for one field; bad characters or padding bits raise YescryptFormatError."""
    out = bytearray()
    pos = 0
    while pos < len(text):
        value = bits = 0
        while pos < len(text):  # one group of up to four characters (24 bits)
            digit = _ATOI64.get(text[pos])
            if digit is None:
                raise YescryptFormatError(
                    f"invalid character {text[pos]!r} in the yescrypt {field}"
                )
            pos += 1
            value |= digit << bits
            bits += 6
            if bits >= 24:
                break
        if bits < 12:  # a group must hold at least one full byte
            raise YescryptFormatError(f"the yescrypt {field} is truncated")
        while True:
            out.append(value & 0xFF)
            value >>= 8
            bits -= 8
            if bits < 8:
                break
        if value:  # the 2 or 4 unused bits must be zero
            raise YescryptFormatError(f"the yescrypt {field} is not canonically encoded")
    return bytes(out)


def _encode_uint(value: int, minimum: int) -> str:
    """encode64_uint32(): a variable-length integer with ``minimum`` subtracted first."""
    if value < minimum:
        raise YescryptFormatError(
            f"yescrypt parameter value {value} is below its minimum {minimum}"
        )
    rest = value - minimum
    start, end, chars, bits = 0, 47, 1, 0
    while True:
        count = (end + 1 - start) << bits
        if rest < count:
            break
        if start >= 63:
            raise YescryptFormatError(f"yescrypt parameter value {value} is too large to encode")
        start = end + 1
        end = start + (62 - end) // 2
        rest -= count
        chars += 1
        bits += 6
    out = [_ITOA64[start + (rest >> bits)]]
    while chars > 1:
        chars -= 1
        bits -= 6
        out.append(_ITOA64[(rest >> bits) & 0x3F])
    return "".join(out)


def _digit(text: str, pos: int) -> int:
    if pos >= len(text):
        raise YescryptFormatError("the yescrypt parameters field is truncated")
    digit = _ATOI64.get(text[pos])
    if digit is None:
        raise YescryptFormatError(
            f"invalid character {text[pos]!r} in the yescrypt parameters field"
        )
    return digit


def _decode_uint(text: str, pos: int, minimum: int) -> tuple[int, int]:
    """decode64_uint32(): return ``(value, position just past the integer)``."""
    start, end, chars, bits = 0, 47, 1, 0
    digit = _digit(text, pos)
    pos += 1
    value = minimum
    while digit > end:
        value += (end + 1 - start) << bits
        start = end + 1
        end = start + (62 - end) // 2
        chars += 1
        bits += 6
    value += (digit - start) << bits
    while chars > 1:
        chars -= 1
        digit = _digit(text, pos)
        pos += 1
        bits -= 6
        value += digit << bits
    return value, pos


def _encode_params(n: int, r: int, p: int, t: int, flags: int) -> str:
    """yescrypt_encode_params_r() for the ``$y$`` flavour: ``$y$<params>$``."""
    if flags < YESCRYPT_RW:
        flavor = flags
    elif flags & _MODE_MASK == YESCRYPT_RW and flags <= YESCRYPT_RW | _RW_FLAVOR_MASK:
        flavor = YESCRYPT_RW + (flags >> 2)
    else:
        raise YescryptFormatError(f"unsupported yescrypt flags {flags}")
    n_log2 = n.bit_length() - 1
    fields = [_encode_uint(flavor, 0), _encode_uint(n_log2, 1), _encode_uint(r, 1)]
    have = 0
    if p != 1:
        have |= 1
    if t:
        have |= 2
    if have:
        fields.append(_encode_uint(have, 1))
    if p != 1:
        fields.append(_encode_uint(p, 2))
    if t:
        fields.append(_encode_uint(t, 1))
    return "$y$" + "".join(fields) + "$"


def _decode_params(text: str) -> tuple[int, int, int, int, int]:
    """Decode the ``$y$`` parameters field like yescrypt_r(): ``(flags, N, r, p, t)``."""
    pos = 0
    flavor, pos = _decode_uint(text, pos, 0)
    if flavor < YESCRYPT_RW:
        flags = flavor
    elif flavor <= YESCRYPT_RW + (_RW_FLAVOR_MASK >> 2):
        flags = YESCRYPT_RW + ((flavor - YESCRYPT_RW) << 2)
    else:
        raise YescryptFormatError(f"invalid yescrypt flavour {flavor}")
    n_log2, pos = _decode_uint(text, pos, 1)
    if n_log2 > 63:
        raise YescryptFormatError("the yescrypt N_log2 parameter exceeds 63")
    r, pos = _decode_uint(text, pos, 1)
    p = 1
    t = 0
    if pos < len(text):
        have, pos = _decode_uint(text, pos, 1)
        if have & ~0xF:
            raise YescryptFormatError(
                f"unsupported bits in the yescrypt 'have' parameter ({have})"
            )
        if have & 1:
            p, pos = _decode_uint(text, pos, 2)
        if have & 2:
            t, pos = _decode_uint(text, pos, 1)
        if have & 4:
            raise YescryptFormatError(
                "yescrypt hashes with a hash-upgrade (g) parameter are not supported"
            )
        if have & 8:
            raise YescryptFormatError(
                "yescrypt hashes that use a ROM (NROM) are not supported: "
                "there is no ROM to verify them with"
            )
    if pos != len(text):
        raise YescryptFormatError(
            f"unexpected character {text[pos]!r} in the yescrypt parameters field"
        )
    return flags, 1 << n_log2, r, p, t


# --- parameter validation ------------------------------------------------


def _memory_bytes(n: int, r: int, p: int, flags: int) -> int:
    """Working memory the reference allocates in yescrypt_kdf_body(): V, B, XY and S.

    V is ``128 * r * N`` bytes whatever p is; only B grows with p.
    """
    total = 128 * r * n + 128 * r * p + 256 * r
    if flags & YESCRYPT_RW:
        total += _SBOX_BYTES * p
    return total


def _validate_params(n: int, r: int, p: int, t: int, flags: int) -> None:
    """Reject parameter sets the reference refuses, or that exceed the memory limit."""
    if flags not in (0, YESCRYPT_WORM, YESCRYPT_DEFAULTS):
        raise YescryptFormatError(
            f"unsupported yescrypt flags {flags}: "
            "expected 0, YESCRYPT_WORM or YESCRYPT_DEFAULTS"
        )
    if t < 0:
        raise YescryptFormatError("the yescrypt t parameter must not be negative")
    if flags == 0 and t:
        raise YescryptFormatError("the yescrypt t parameter must be 0 for classic scrypt (flags 0)")
    if n <= 1 or n & (n - 1):
        raise YescryptFormatError(
            "the yescrypt N parameter must be a power of two greater than 1"
        )
    if r < 1 or p < 1:
        raise YescryptFormatError("the yescrypt r and p parameters must be at least 1")
    if r * p >= 1 << 30:
        raise YescryptFormatError("the yescrypt r * p must be below 2^30")
    if n > 0xFFFFFFFFFFFFFFFF // (t + 1):
        raise YescryptFormatError("the yescrypt t parameter is too large for N")
    if flags & YESCRYPT_RW and n // p <= 1:
        raise YescryptFormatError(
            f"N must be greater than p for the default yescrypt flags (N / p = {n // p})"
        )
    memory = _memory_bytes(n, r, p, flags)
    if memory > _MAX_MEMORY:
        raise YescryptFormatError(
            f"the yescrypt parameters need {memory:,} bytes of working memory, "
            f"above the {_MAX_MEMORY:,}-byte (1 GiB) limit"
        )


def parse_yescrypt(stored: str) -> YescryptParams:
    """Strictly parse a ``$y$<params>$<salt_b64>$<digest_b64>`` string.

    The parameters field is decoded exactly like the reference's ``yescrypt_r()``
    and the base-64 fields like its ``decode64()``; then the tool's limits are
    applied (no ROM, a 1..64 byte salt, a 32-byte digest, at most 1 GiB of
    working memory).  Any other input raises YescryptFormatError.
    """
    if not isinstance(stored, str):
        raise YescryptFormatError(f"a yescrypt hash must be a str, not {type(stored).__name__}")
    if not stored.startswith("$y$"):
        raise YescryptFormatError("a yescrypt hash must start with '$y$'")
    parts = stored.split("$")
    if len(parts) != 5:
        raise YescryptFormatError(
            "a yescrypt hash must have the form $y$<params>$<salt>$<digest>"
        )
    _, _, params_text, salt_text, digest_text = parts
    flags, n, r, p, t = _decode_params(params_text)
    _validate_params(n, r, p, t, flags)
    salt = _decode64(salt_text, "salt")
    if not 1 <= len(salt) <= 64:
        raise YescryptFormatError(f"the yescrypt salt must be 1..64 bytes, not {len(salt)}")
    digest = _decode64(digest_text, "digest")
    if len(digest) != 32:
        raise YescryptFormatError(
            f"the yescrypt digest must be 32 bytes (43 characters), not {len(digest)} bytes"
        )
    return YescryptParams(n=n, r=r, p=p, t=t, flags=flags, salt=salt, digest=digest)


# --- KDF: Salsa20 cores --------------------------------------------------


_WORDS = struct.Struct("<16I")
_LANES = struct.Struct("<8Q")
# The reference's "SIMD shuffle" moves word i of a loaded block to position i * 5 % 16.
_SHUFFLE = tuple(i * 5 % 16 for i in range(16))
_UNSHUFFLE = tuple(_SHUFFLE.index(j) for j in range(16))
_SHUFFLE_GET = itemgetter(*_SHUFFLE)  # result[i] = source[i * 5 % 16]
_UNSHUFFLE_GET = itemgetter(*_UNSHUFFLE)  # the inverse permutation, also as a gather


def _salsa20(words: list[int], rounds: int) -> None:
    """Apply the Salsa20 core to 16 words in place (the reference's salsa20())."""
    m32 = 0xFFFFFFFF
    # SIMD unshuffle: x[i * 5 % 16] = B[i]
    (
        x0, x1, x2, x3, x4, x5, x6, x7,
        x8, x9, x10, x11, x12, x13, x14, x15,
    ) = _UNSHUFFLE_GET(words)
    for _ in range(rounds // 2):
        # Operate on columns
        t = (x0 + x12) & m32
        x4 = (x4 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x4 + x0) & m32
        x8 = (x8 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x8 + x4) & m32
        x12 = (x12 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x12 + x8) & m32
        x0 = (x0 ^ (t << 18) ^ (t >> 14)) & m32
        t = (x5 + x1) & m32
        x9 = (x9 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x9 + x5) & m32
        x13 = (x13 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x13 + x9) & m32
        x1 = (x1 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x1 + x13) & m32
        x5 = (x5 ^ (t << 18) ^ (t >> 14)) & m32
        t = (x10 + x6) & m32
        x14 = (x14 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x14 + x10) & m32
        x2 = (x2 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x2 + x14) & m32
        x6 = (x6 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x6 + x2) & m32
        x10 = (x10 ^ (t << 18) ^ (t >> 14)) & m32
        t = (x15 + x11) & m32
        x3 = (x3 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x3 + x15) & m32
        x7 = (x7 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x7 + x3) & m32
        x11 = (x11 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x11 + x7) & m32
        x15 = (x15 ^ (t << 18) ^ (t >> 14)) & m32
        # Operate on rows
        t = (x0 + x3) & m32
        x1 = (x1 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x1 + x0) & m32
        x2 = (x2 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x2 + x1) & m32
        x3 = (x3 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x3 + x2) & m32
        x0 = (x0 ^ (t << 18) ^ (t >> 14)) & m32
        t = (x5 + x4) & m32
        x6 = (x6 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x6 + x5) & m32
        x7 = (x7 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x7 + x6) & m32
        x4 = (x4 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x4 + x7) & m32
        x5 = (x5 ^ (t << 18) ^ (t >> 14)) & m32
        t = (x10 + x9) & m32
        x11 = (x11 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x11 + x10) & m32
        x8 = (x8 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x8 + x11) & m32
        x9 = (x9 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x9 + x8) & m32
        x10 = (x10 ^ (t << 18) ^ (t >> 14)) & m32
        t = (x15 + x14) & m32
        x12 = (x12 ^ (t << 7) ^ (t >> 25)) & m32
        t = (x12 + x15) & m32
        x13 = (x13 ^ (t << 9) ^ (t >> 23)) & m32
        t = (x13 + x12) & m32
        x14 = (x14 ^ (t << 13) ^ (t >> 19)) & m32
        t = (x14 + x13) & m32
        x15 = (x15 ^ (t << 18) ^ (t >> 14)) & m32
    # SIMD shuffle: B[i] += x[i * 5 % 16]
    words[0] = (words[0] + x0) & m32
    words[1] = (words[1] + x5) & m32
    words[2] = (words[2] + x10) & m32
    words[3] = (words[3] + x15) & m32
    words[4] = (words[4] + x4) & m32
    words[5] = (words[5] + x9) & m32
    words[6] = (words[6] + x14) & m32
    words[7] = (words[7] + x3) & m32
    words[8] = (words[8] + x8) & m32
    words[9] = (words[9] + x13) & m32
    words[10] = (words[10] + x2) & m32
    words[11] = (words[11] + x7) & m32
    words[12] = (words[12] + x12) & m32
    words[13] = (words[13] + x1) & m32
    words[14] = (words[14] + x6) & m32
    words[15] = (words[15] + x11) & m32


def _blockmix_salsa8(x: list[int]) -> list[int]:
    """BlockMix_{salsa20/8, r} (the reference's blockmix_salsa8()) on 2r 64-byte blocks."""
    mix = list(_WORDS.unpack(x[-1].to_bytes(64, "little")))  # X <-- B_{2r - 1}
    y = []
    for block in x:
        words = _WORDS.unpack(block.to_bytes(64, "little"))
        mix = [a ^ b for a, b in zip(mix, words, strict=True)]  # X <-- H(X xor B_i)
        _salsa20(mix, 8)
        y.append(int.from_bytes(_WORDS.pack(*mix), "little"))  # Y_i <-- X
    return y[0::2] + y[1::2]  # (Y_0, Y_2 ... Y_{2r-2}, Y_1, Y_3 ... Y_{2r-1})


# --- KDF: pwxform --------------------------------------------------------


class _PwxForm:
    """pwxform_ctx_t: the three rotating S-boxes of one chunk and the write cursor ``w``."""

    __slots__ = ("s0", "s1", "s2", "w")

    def __init__(self, table: list[int]) -> None:
        size = len(table) // 3
        self.s2 = table[:size]
        self.s1 = table[size:2 * size]
        self.s0 = table[2 * size:]
        self.w = 0


def _pwxform(block: int, ctx: _PwxForm) -> int:
    """pwxform(B) (the reference's pwxform()): six rounds over the block's four pairs.

    ``block`` is 64 bytes as a little-endian integer.  ``a_j``/``b_j`` are the
    64-bit B_{j,0}/B_{j,1}; the low and high halves of a_j pick one entry each
    from S0 and S1, and the middle rounds also write their results into S2.
    """
    s0, s1, s2, w = ctx.s0, ctx.s1, ctx.s2, ctx.w
    a0, b0, a1, b1, a2, b2, a3, b3 = _LANES.unpack(block.to_bytes(64, "little"))
    m32 = 0xFFFFFFFF
    m64 = 0xFFFFFFFFFFFFFFFF
    mask = 510  # Smask >> 3, in 8-byte S-box entries
    for i in range(6):
        # B_{j,k} <-- (hi(B_{j,k}) * lo(B_{j,k}) + S0_{p0,k}) xor S1_{p1,k}
        h = a0 >> 32
        p0 = (a0 >> 3) & mask
        p1 = (h >> 3) & mask
        a0 = ((h * (a0 & m32) + s0[p0]) & m64) ^ s1[p1]
        b0 = (((b0 >> 32) * (b0 & m32) + s0[p0 + 1]) & m64) ^ s1[p1 + 1]
        h = a1 >> 32
        p0 = (a1 >> 3) & mask
        p1 = (h >> 3) & mask
        a1 = ((h * (a1 & m32) + s0[p0]) & m64) ^ s1[p1]
        b1 = (((b1 >> 32) * (b1 & m32) + s0[p0 + 1]) & m64) ^ s1[p1 + 1]
        h = a2 >> 32
        p0 = (a2 >> 3) & mask
        p1 = (h >> 3) & mask
        a2 = ((h * (a2 & m32) + s0[p0]) & m64) ^ s1[p1]
        b2 = (((b2 >> 32) * (b2 & m32) + s0[p0 + 1]) & m64) ^ s1[p1 + 1]
        h = a3 >> 32
        p0 = (a3 >> 3) & mask
        p1 = (h >> 3) & mask
        a3 = ((h * (a3 & m32) + s0[p0]) & m64) ^ s1[p1]
        b3 = (((b3 >> 32) * (b3 & m32) + s0[p0 + 1]) & m64) ^ s1[p1 + 1]
        if 0 < i < 5:  # never in the first or the last round
            s2[w:w + 8] = (a0, b0, a1, b1, a2, b2, a3, b3)  # S2_w <-- B_j
            w += 8
    ctx.s0, ctx.s1, ctx.s2 = s2, s0, s1  # (S0, S1, S2) <-- (S2, S0, S1)
    ctx.w = w & 511
    return int.from_bytes(_LANES.pack(a0, b0, a1, b1, a2, b2, a3, b3), "little")


def _blockmix_pwxform(x: list[int], ctx: _PwxForm) -> list[int]:
    """BlockMix with pwxform (the reference's blockmix_pwxform()) on 2r 64-byte blocks."""
    out = []
    mix = x[-1]  # X <-- B'_{r_1 - 1}
    for block in x:  # r_1 = 128r / 64 = 2r > 1, so every block is XORed in
        mix = _pwxform(mix ^ block, ctx)
        out.append(mix)  # B'_i <-- X
    last = list(_WORDS.unpack(out[-1].to_bytes(64, "little")))
    _salsa20(last, 2)  # B_{2r - 1} <-- H(B_{2r - 1})
    out[-1] = int.from_bytes(_WORDS.pack(*last), "little")
    return out


# --- KDF: smix -----------------------------------------------------------


def _integerify(x: list[int]) -> int:
    """Parse words 13 and 0 of the last block as a little-endian 64-bit integer."""
    last = x[-1]
    return ((last >> 384) & 0xFFFFFFFF00000000) | (last & 0xFFFFFFFF)


def _wrap(value: int, i: int) -> int:
    """Wrap ``value`` into 0..i-1 (the reference's wrap() and p2floor())."""
    floor = 1 << (i.bit_length() - 1)
    return (value & (floor - 1)) + (i - floor)


def _load(data: bytes | bytearray, offset: int, count: int) -> list[int]:
    """X <-- B with the SIMD shuffle: each 64-byte block becomes one integer."""
    return [
        int.from_bytes(_WORDS.pack(*_SHUFFLE_GET(_WORDS.unpack_from(data, at))), "little")
        for at in range(offset, offset + 64 * count, 64)
    ]


def _store(data: bytearray, offset: int, x: list[int]) -> None:
    """B' <-- X, the inverse of _load()."""
    for at, block in zip(range(offset, offset + 64 * len(x), 64), x, strict=True):
        words = _UNSHUFFLE_GET(_WORDS.unpack(block.to_bytes(64, "little")))
        data[at:at + 64] = _WORDS.pack(*words)


def _smix1(
    x: list[int], n: int, rw: bool, v: list[list[int]], v_base: int, ctx: _PwxForm | None
) -> list[int]:
    """First SMix loop (the reference's smix1()): V_i <-- X, then X <-- H(X xor V_j)."""
    for i in range(n):
        v[v_base + i] = x  # V_i <-- X
        if rw and i > 1:  # X <-- X xor V_j, with j = Wrap(Integerify(X), i)
            x = [a ^ b for a, b in zip(x, v[v_base + _wrap(_integerify(x), i)], strict=True)]
        x = _blockmix_salsa8(x) if ctx is None else _blockmix_pwxform(x, ctx)  # X <-- H(X)
    return x


def _smix2(
    x: list[int], n: int, nloop: int, rw: bool, v: list[list[int]], v_base: int,
    ctx: _PwxForm | None,
) -> list[int]:
    """Second SMix loop (the reference's smix2()); with ``rw`` every visited V_j is updated."""
    mask = n - 1
    for _ in range(nloop):
        j = v_base + (_integerify(x) & mask)
        x = [a ^ b for a, b in zip(x, v[j], strict=True)]  # X <-- X xor V_j
        if rw:
            v[j] = x  # V_j <-- X
        x = _blockmix_salsa8(x) if ctx is None else _blockmix_pwxform(x, ctx)  # X <-- H(X)
    return x


def _loop_counts(n: int, p: int, t: int, rw: bool) -> tuple[int, int, int]:
    """The loop counts of the reference's smix(): ``(Nchunk, Nloop_all, Nloop_rw)``."""
    n_chunk = n // p
    nloop_all = n_chunk
    if rw:
        if t <= 1:
            if t:
                nloop_all *= 2  # 2/3
            nloop_all = (nloop_all + 2) // 3  # 1/3, round up
        else:
            nloop_all *= t - 1
        nloop_rw = nloop_all // p
    else:
        if t:
            if t == 1:
                nloop_all += (nloop_all + 1) // 2  # 1.5, round up
            nloop_all *= t
        nloop_rw = 0
    n_chunk &= ~1  # round down to even
    nloop_all = (nloop_all + 1) & ~1  # round up to even
    nloop_rw = (nloop_rw + 1) & ~1  # round up to even
    return n_chunk, nloop_all, nloop_rw


def _init_sboxes(b: bytearray, offset: int) -> list[int]:
    """SMix1_1(B_i, Sbytes / 128, S_i, no flags): derive chunk i's S-boxes from B_i."""
    rows = _SBOX_BYTES // 128
    v: list[list[int]] = [[]] * rows  # each V_i holds 128 bytes, i.e. two 64-byte blocks
    _store(b, offset, _smix1(_load(b, offset, 2), rows, False, v, 0, None))
    return [
        lane
        for row in v
        for block in row
        for lane in _LANES.unpack(block.to_bytes(64, "little"))
    ]


def _smix_rw(b: bytearray, n: int, r: int, p: int, t: int, passwd: bytes) -> bytes:
    """smix() with YESCRYPT_RW: p chunks, each with its own S-boxes.

    Returns the ``passwd`` the reference ends up with; it is re-keyed with an HMAC
    of the first chunk.
    """
    n_chunk, nloop_all, nloop_rw = _loop_counts(n, p, t, rw=True)
    v: list[list[int]] = [[]] * n  # every entry is written by _smix1() before it is read
    contexts = []
    v_chunk = 0
    for i in range(p):
        at = 128 * r * i
        ctx = _PwxForm(_init_sboxes(b, at))
        contexts.append(ctx)
        if i == 0:
            # passwd <-- HMAC-SHA256(B_{0, 2r-1}, passwd)
            passwd = hmac.digest(b[at + 128 * r - 64:at + 128 * r], passwd, "sha256")
        n_p = n_chunk if i < p - 1 else n - v_chunk
        p2_floor = 1 << (n_p.bit_length() - 1)  # p2floor(Np)
        x = _load(b, at, 2 * r)
        # smix1() ends by storing X into B and smix2() starts by loading it back; the two cancel.
        x = _smix1(x, n_p, True, v, v_chunk, ctx)
        x = _smix2(x, p2_floor, nloop_rw, True, v, v_chunk, ctx)
        _store(b, at, x)
        v_chunk += n_chunk
    for i, ctx in enumerate(contexts):
        at = 128 * r * i
        x = _load(b, at, 2 * r)
        x = _smix2(x, n, nloop_all - nloop_rw, False, v, 0, ctx)
        _store(b, at, x)
    return passwd


def _smix_scrypt(b: bytearray, n: int, r: int, p: int, t: int) -> None:
    """smix() without YESCRYPT_RW: classic scrypt or YESCRYPT_WORM, p independent chunks."""
    _, nloop_all, _ = _loop_counts(n, 1, t, rw=False)
    v: list[list[int]] = [[]] * n
    for i in range(p):
        at = 128 * r * i
        x = _load(b, at, 2 * r)
        x = _smix1(x, n, False, v, 0, None)
        x = _smix2(x, n, nloop_all, False, v, 0, None)  # Nloop_rw is 0: the only smix2() call
        _store(b, at, x)


def _kdf_body(
    password: bytes,
    salt: bytes,
    n: int,
    r: int,
    p: int,
    t: int,
    flags: int,
    prehash: bool,
    out_len: int,
) -> bytes:
    """yescrypt_kdf_body() for parameters that are already validated."""
    passwd = password
    if flags:
        # passwd <-- HMAC-SHA256("yescrypt-prehash", passwd); 16 key bytes when pre-hashing
        passwd = hmac.digest(b"yescrypt-prehash"[:16 if prehash else 8], password, "sha256")
    b = bytearray(hashlib.pbkdf2_hmac("sha256", passwd, salt, 1, 128 * r * p))
    if flags:
        passwd = bytes(b[:32])
    if flags & YESCRYPT_RW:
        passwd = _smix_rw(b, n, r, p, t, passwd)
    else:
        _smix_scrypt(b, n, r, p, t)
    out = bytearray(hashlib.pbkdf2_hmac("sha256", passwd, b, 1, out_len))
    if flags and not prehash:
        # SCRAM-style finish: the first min(out_len, 32) bytes become SHA256(HMAC(DK, "Client Key"))
        key = bytes(out[:32])
        if out_len < 32:
            key = hashlib.pbkdf2_hmac("sha256", passwd, b, 1, 32)
        clen = min(out_len, 32)
        out[:clen] = hashlib.sha256(hmac.digest(key, b"Client Key", "sha256")).digest()[:clen]
    return bytes(out)


# --- public API ----------------------------------------------------------


def yescrypt_kdf(
    password: bytes,
    salt: bytes,
    *,
    n: int,
    r: int,
    p: int,
    t: int,
    flags: int,
    out_len: int = 32,
) -> bytes:
    """Compute yescrypt(password, salt) with the given parameters (the reference's yescrypt_kdf()).

    ``n`` (N) must be a power of two above 1 and ``flags`` one of 0, YESCRYPT_WORM or
    YESCRYPT_DEFAULTS.  Raises YescryptFormatError (a ValueError) for parameters the reference
    rejects or that need more than 1 GiB of working memory, and ValueError for ``out_len`` < 1.
    """
    _validate_params(n, r, p, t, flags)
    if out_len < 1:
        raise ValueError("out_len must be positive")
    if flags & YESCRYPT_RW and n // p >= 0x100 and n // p * r >= 0x20000:
        # Large enough settings first derive a key with N / 64, t = 0 and pre-hashing.
        password = _kdf_body(password, salt, n >> 6, r, p, 0, flags, True, 32)
    return _kdf_body(password, salt, n, r, p, t, flags, False, out_len)


def yescrypt_verify(candidate: str, params: YescryptParams) -> bool:
    """True when UTF-8(candidate) reproduces the stored digest (constant-time compare)."""
    digest = yescrypt_kdf(
        candidate.encode("utf-8"),
        params.salt,
        n=params.n,
        r=params.r,
        p=params.p,
        t=params.t,
        flags=params.flags,
    )
    return hmac.compare_digest(digest, params.digest)


def yescrypt_hash(
    password: bytes | str,
    salt: bytes,
    *,
    n: int,
    r: int,
    p: int = 1,
    t: int = 0,
    flags: int = YESCRYPT_DEFAULTS,
) -> str:
    """Return the ``$y$<params>$<salt>$<digest>`` string for ``password`` (a 32-byte digest).

    ``salt`` must be 1..64 bytes, as parse_yescrypt() requires; a ``str`` password is UTF-8
    encoded.  Raises YescryptFormatError for unsupported parameters or a wrong salt length.
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    salt = bytes(salt)
    if not 1 <= len(salt) <= 64:
        raise YescryptFormatError(f"the yescrypt salt must be 1..64 bytes, not {len(salt)}")
    _validate_params(n, r, p, t, flags)
    setting = _encode_params(n, r, p, t, flags) + _encode64(salt)
    digest = yescrypt_kdf(password, salt, n=n, r=r, p=p, t=t, flags=flags)
    return f"{setting}${_encode64(digest)}"
