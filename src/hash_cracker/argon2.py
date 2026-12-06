"""Pure-Python Argon2id (RFC 9106) with PHC-string parsing.

Argon2id is the memory-hard password-hashing function used by modern web
frameworks; ``hashlib`` does not provide it and the project takes no native
dependencies, so the compression function ``G``, the variable-length hash
``H'``, and the PHC string codec are implemented here on top of
``hashlib.blake2b``. Only the ``argon2id`` variant is supported, for version
0x13 (the RFC) and the legacy version 0x10.

The implementation is validated against the RFC 9106 Argon2id test vector,
the PHC winner's official known-answer files for both versions (pre-hash
digest, every memory block after each pass, and the tag), and the reference
implementation's ``test.c`` vectors.

Pure Python needs roughly a third of a millisecond per 1 KiB block, so a
64 MiB ``t=3`` hash costs about a minute per candidate; callers must budget
for that.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from array import array
from collections.abc import Sequence
from dataclasses import dataclass
from string import ascii_letters, digits

_TYPE_ARGON2ID = 2  # y: 0 = Argon2d, 1 = Argon2i, 2 = Argon2id
_SYNC_POINTS = 4  # vertical slices per lane
_BLOCK_WORDS = 128  # a 1 KiB block holds 128 64-bit words
_WORD_MASK = (1 << 64) - 1
_LOW32_MASK = (1 << 32) - 1
_VERSION_10 = 0x10
_VERSION_13 = 0x13
_MIN_SALT_BYTES = 8
_MIN_TAG_BYTES = 4
_MAX_TAG_BYTES = 64
_MAX_MEMORY_KIB = 1_048_576  # 1 GiB of block memory
_MAX_PARALLELISM = 32  # hashcat mode 34000's lane limit
_DIGITS = frozenset("0123456789")
_BASE64_CHARS = frozenset(ascii_letters + digits + "+/")

_SHAPE = "expected the shape $argon2id$v=<version>$m=<m>,t=<t>,p=<p>$<salt>$<tag>"
_VARIANT = "only the Argon2id variant is supported"
_BASE64 = "a base64 field is not valid"


@dataclass(frozen=True)
class Argon2Params:
    """Cost parameters and embedded material of a stored Argon2id hash."""

    memory_kib: int
    iterations: int
    parallelism: int
    version: int  # 19 (0x13) or 16 (0x10)
    salt: bytes
    tag: bytes
    key: bytes = b""  # the optional secret (PHC field `key=`)
    data: bytes = b""  # the optional associated data (PHC field `data=`)


class Argon2FormatError(ValueError):
    """Raised when an Argon2id hash string is malformed or uses unsupported parameters."""


def parse_argon2id(stored: str) -> Argon2Params:
    """Strictly parse a ``$argon2id$...`` PHC string; raise Argon2FormatError otherwise.

    The accepted shape is exactly
    ``$argon2id$v=<16|19>$m=<m>,t=<t>,p=<p>[,key=<b64>][,data=<b64>]$<b64salt>$<b64tag>``
    with unpadded standard base64, no whitespace, and nothing after the tag.
    """
    parts = stored.split("$")
    if len(parts) == 6 and not parts[0] and parts[1] != "argon2id":
        raise Argon2FormatError(_VARIANT)
    if len(parts) != 6 or parts[0] or parts[1] != "argon2id":
        raise Argon2FormatError(_SHAPE)
    _, _, version_field, cost_field, salt_field, tag_field = parts
    version = _parse_decimal(_field_value(version_field, "v"))
    values = _parse_cost_field(cost_field)
    memory_kib = _parse_decimal(values["m"])
    iterations = _parse_decimal(values["t"])
    parallelism = _parse_decimal(values["p"])
    if iterations > 0xFFFFFFFF:
        # The iteration count is a 32-bit field of the pre-hash.
        raise Argon2FormatError(_SHAPE)
    key = _decode_base64(values["key"]) if "key" in values else b""
    data = _decode_base64(values["data"]) if "data" in values else b""
    salt = _decode_base64(salt_field)
    tag = _decode_base64(tag_field)
    _validate_costs(memory_kib, iterations, parallelism, version, len(tag))
    if len(salt) < _MIN_SALT_BYTES:
        raise Argon2FormatError("the salt must be at least 8 bytes")
    return Argon2Params(
        memory_kib=memory_kib,
        iterations=iterations,
        parallelism=parallelism,
        version=version,
        salt=salt,
        tag=tag,
        key=key,
        data=data,
    )


def argon2id_verify(candidate: str, params: Argon2Params) -> bool:
    """True when UTF-8(candidate) reproduces the stored tag (constant-time compare)."""
    tag = argon2id_kdf(
        candidate.encode("utf-8"),
        memory_kib=params.memory_kib,
        iterations=params.iterations,
        parallelism=params.parallelism,
        salt=params.salt,
        version=params.version,
        out_len=len(params.tag),
        key=params.key,
        data=params.data,
    )
    return hmac.compare_digest(tag, params.tag)


def argon2id_kdf(
    password: bytes,
    *,
    memory_kib: int,
    iterations: int,
    parallelism: int,
    salt: bytes,
    version: int = 19,
    out_len: int = 32,
    key: bytes = b"",
    data: bytes = b"",
) -> bytes:
    """Return the ``out_len``-byte Argon2id tag of ``password`` (RFC 9106).

    ``memory_kib`` is the requested cost ``m``; the block count actually used
    is ``m' = 4*p*floor(m/(4*p))``. Unsupported parameters raise
    Argon2FormatError.
    """
    memory_blocks = _validate_costs(memory_kib, iterations, parallelism, version, out_len)
    if len(salt) < _MIN_SALT_BYTES:
        raise Argon2FormatError("the salt must be at least 8 bytes")
    pre_hash = _pre_hash(
        password,
        salt,
        key,
        data,
        memory_kib=memory_kib,
        iterations=iterations,
        parallelism=parallelism,
        version=version,
        out_len=out_len,
    )
    memory = array("Q", [0]) * (memory_blocks * _BLOCK_WORDS)
    _fill_memory(
        memory,
        pre_hash,
        memory_blocks=memory_blocks,
        iterations=iterations,
        parallelism=parallelism,
        version=version,
    )
    return _finalize(
        memory,
        parallelism=parallelism,
        lane_length=memory_blocks // parallelism,
        out_len=out_len,
    )


def argon2id_hash(
    password: bytes | str,
    salt: bytes,
    *,
    memory_kib: int,
    iterations: int,
    parallelism: int,
    version: int = 19,
    out_len: int = 32,
    key: bytes = b"",
    data: bytes = b"",
) -> str:
    """Return a PHC string such as ``$argon2id$v=19$m=65536,t=3,p=1$<b64salt>$<b64tag>``.

    ``key`` and ``data`` are appended as ``key=``/``data=`` fields only when
    non-empty; the result round-trips through :func:`parse_argon2id`.
    """
    password_bytes = password.encode("utf-8") if isinstance(password, str) else password
    tag = argon2id_kdf(
        password_bytes,
        memory_kib=memory_kib,
        iterations=iterations,
        parallelism=parallelism,
        salt=salt,
        version=version,
        out_len=out_len,
        key=key,
        data=data,
    )
    costs = f"m={memory_kib},t={iterations},p={parallelism}"
    for name, value in (("key", key), ("data", data)):
        if value:
            costs += f",{name}={_encode_base64(value)}"
    return (
        "$argon2id$v=" + str(version) + "$" + costs + "$"
        + _encode_base64(salt) + "$" + _encode_base64(tag)
    )


# --- Parameter validation -------------------------------------------------


def _validate_costs(
    memory_kib: int, iterations: int, parallelism: int, version: int, out_len: int
) -> int:
    """Check the cost parameters and return the block count ``m'`` (RFC 9106, section 3.2)."""
    if version not in (_VERSION_10, _VERSION_13):
        raise Argon2FormatError("the version must be 16 or 19")
    if not 1 <= iterations <= 0xFFFFFFFF:
        raise Argon2FormatError("the iteration count must be at least 1")
    if not 1 <= parallelism <= _MAX_PARALLELISM:
        raise Argon2FormatError(f"the parallelism must be between 1 and {_MAX_PARALLELISM}")
    if not _MIN_TAG_BYTES <= out_len <= _MAX_TAG_BYTES:
        raise Argon2FormatError(f"the tag must be {_MIN_TAG_BYTES}-{_MAX_TAG_BYTES} bytes")
    if memory_kib > _MAX_MEMORY_KIB:
        raise Argon2FormatError(
            f"the memory {memory_kib} KiB is above the {_MAX_MEMORY_KIB} KiB limit"
        )
    memory_blocks = 4 * parallelism * (memory_kib // (4 * parallelism))
    if memory_blocks < 8 * parallelism:
        raise Argon2FormatError(f"the memory must be at least {8 * parallelism} KiB")
    return memory_blocks


# --- PHC string helpers ---------------------------------------------------


def _field_value(field: str, name: str) -> str:
    """Return the value of a ``<name>=<value>`` field, or raise if the name differs."""
    name_found, separator, value = field.partition("=")
    if not separator or name_found != name:
        raise Argon2FormatError(_SHAPE)
    return value


def _parse_cost_field(field: str) -> dict[str, str]:
    """Split ``m=<m>,t=<t>,p=<p>[,key=<b64>][,data=<b64>]`` into a name/value mapping."""
    items = [item.partition("=") for item in field.split(",")]
    names = tuple(name for name, _, _ in items)
    if (
        names[:3] != ("m", "t", "p")
        or names[3:] not in ((), ("key",), ("data",), ("key", "data"))
        or not all(separator for _, separator, _ in items)
    ):
        raise Argon2FormatError(_SHAPE)
    return {name: value for name, _, value in items}


def _parse_decimal(text: str) -> int:
    """Parse a canonical decimal integer (ASCII digits, no leading zeros)."""
    if (
        not text
        or not _DIGITS.issuperset(text)
        or len(text) > 10
        or (len(text) > 1 and text[0] == "0")
    ):
        raise Argon2FormatError(_SHAPE)
    return int(text)


def _encode_base64(raw: bytes) -> str:
    """Encode unpadded standard base64, as the reference implementation does."""
    return base64.b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_base64(token: str) -> bytes:
    """Strictly decode unpadded standard base64.

    ``=`` padding, characters outside the standard alphabet, impossible
    lengths, and non-zero trailing bits are rejected.
    """
    if not token or len(token) % 4 == 1 or not _BASE64_CHARS.issuperset(token):
        raise Argon2FormatError(_BASE64)
    raw = base64.b64decode(token + "=" * (-len(token) % 4))
    if _encode_base64(raw) != token:
        raise Argon2FormatError(_BASE64)
    return raw


# --- Argon2 core (RFC 9106, section 3) -----------------------------------


def _gb(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    """One BLAKE2b round with 64-bit multiplications (RFC 9106, Figure 19)."""
    a = (a + b + 2 * (a & _LOW32_MASK) * (b & _LOW32_MASK)) & _WORD_MASK
    t = d ^ a
    d = ((t >> 32) | (t << 32)) & _WORD_MASK
    c = (c + d + 2 * (c & _LOW32_MASK) * (d & _LOW32_MASK)) & _WORD_MASK
    t = b ^ c
    b = ((t >> 24) | (t << 40)) & _WORD_MASK
    a = (a + b + 2 * (a & _LOW32_MASK) * (b & _LOW32_MASK)) & _WORD_MASK
    t = d ^ a
    d = ((t >> 16) | (t << 48)) & _WORD_MASK
    c = (c + d + 2 * (c & _LOW32_MASK) * (d & _LOW32_MASK)) & _WORD_MASK
    t = b ^ c
    b = ((t >> 63) | (t << 1)) & _WORD_MASK
    return a, b, c, d


def _permute(v: Sequence[int]) -> tuple[int, ...]:
    """Permutation P over 16 words viewed as a 4x4 matrix (RFC 9106, Figure 18)."""
    v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15 = v
    v0, v4, v8, v12 = _gb(v0, v4, v8, v12)
    v1, v5, v9, v13 = _gb(v1, v5, v9, v13)
    v2, v6, v10, v14 = _gb(v2, v6, v10, v14)
    v3, v7, v11, v15 = _gb(v3, v7, v11, v15)
    v0, v5, v10, v15 = _gb(v0, v5, v10, v15)
    v1, v6, v11, v12 = _gb(v1, v6, v11, v12)
    v2, v7, v8, v13 = _gb(v2, v7, v8, v13)
    v3, v4, v9, v14 = _gb(v3, v4, v9, v14)
    return (v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15)


def _compress(block_r: Sequence[int]) -> list[int]:
    """Return ``Z xor R`` for ``R = X xor Y``: P row-wise, then column-wise (section 3.5)."""
    q: list[int] = []
    for row in range(0, _BLOCK_WORDS, 16):
        q.extend(_permute(block_r[row : row + 16]))
    z = [0] * _BLOCK_WORDS
    for col in range(0, 16, 2):
        mixed = _permute(
            (
                q[col],
                q[col + 1],
                q[col + 16],
                q[col + 17],
                q[col + 32],
                q[col + 33],
                q[col + 48],
                q[col + 49],
                q[col + 64],
                q[col + 65],
                q[col + 80],
                q[col + 81],
                q[col + 96],
                q[col + 97],
                q[col + 112],
                q[col + 113],
            )
        )
        for k in range(8):
            z[col + 16 * k] = mixed[2 * k]
            z[col + 16 * k + 1] = mixed[2 * k + 1]
    return [a ^ b for a, b in zip(z, block_r, strict=True)]


def _compress_into(
    memory: array[int], previous: int, reference: int, current: int, with_xor: bool
) -> None:
    """Store ``G(B[previous], B[reference])`` in block ``current``.

    With ``with_xor`` the old block is xored in as well (second pass and
    later, version 0x13 only).
    """
    r = [
        a ^ b
        for a, b in zip(
            memory[previous * _BLOCK_WORDS : (previous + 1) * _BLOCK_WORDS],
            memory[reference * _BLOCK_WORDS : (reference + 1) * _BLOCK_WORDS],
            strict=True,
        )
    ]
    block = _compress(r)
    if with_xor:
        old = memory[current * _BLOCK_WORDS : (current + 1) * _BLOCK_WORDS]
        block = [a ^ b for a, b in zip(block, old, strict=True)]
    memory[current * _BLOCK_WORDS : (current + 1) * _BLOCK_WORDS] = array("Q", block)


def _segment_addresses(
    pass_number: int,
    lane: int,
    slice_number: int,
    *,
    memory_blocks: int,
    iterations: int,
    segment_length: int,
) -> list[int]:
    """Data-independent reference values for one segment (RFC 9106, section 3.4.1.2)."""
    prefix = struct.pack(
        "<6Q", pass_number, lane, slice_number, memory_blocks, iterations, _TYPE_ARGON2ID
    )
    addresses: list[int] = []
    while len(addresses) < segment_length:
        counter = len(addresses) // _BLOCK_WORDS + 1
        input_block = prefix + struct.pack("<Q", counter) + bytes(968)
        # G(ZERO, G(ZERO, input)); xoring with the zero block is a no-op.
        addresses.extend(_compress(_compress(struct.unpack("<128Q", input_block))))
    return addresses[:segment_length]


def _reference_block(
    pseudo_rand: int,
    *,
    lane: int,
    index: int,
    pass_number: int,
    slice_number: int,
    lanes: int,
    lane_length: int,
    segment_length: int,
) -> tuple[int, int]:
    """Map J1, J2 to the lane and column of the reference block (section 3.4.2).

    ``area`` is the number of candidate blocks (|W|) and ``start`` the column
    of the oldest candidate; candidates are the last three finished segments
    plus, in the current lane, the blocks computed so far in this segment.
    """
    ref_lane = (pseudo_rand >> 32) % lanes
    if pass_number == 0:
        start = 0
        area = slice_number * segment_length
        if slice_number == 0:
            ref_lane = lane  # only the current lane has finished blocks
    else:
        start = ((slice_number + 1) * segment_length) % lane_length
        area = 3 * segment_length
    if ref_lane == lane:
        area += index - 1
    elif index == 0:
        area -= 1  # other lane: its newest block is still being computed
    square = ((pseudo_rand & _LOW32_MASK) ** 2) >> 32
    ref_column = (start + area - 1 - ((area * square) >> 32)) % lane_length
    return ref_lane, ref_column


def _fill_memory(
    memory: array[int],
    pre_hash: bytes,
    *,
    memory_blocks: int,
    iterations: int,
    parallelism: int,
    version: int,
) -> None:
    """Fill the block memory, pass by pass and slice by slice (section 3.2, steps 3-6)."""
    lane_length = memory_blocks // parallelism
    segment_length = lane_length // _SYNC_POINTS
    for lane in range(parallelism):
        for column in range(2):
            block = _hash_prime(pre_hash + struct.pack("<2I", column, lane), 1024)
            offset = (lane * lane_length + column) * _BLOCK_WORDS
            memory[offset : offset + _BLOCK_WORDS] = array("Q", struct.unpack("<128Q", block))
    for pass_number in range(iterations):
        # Version 0x13 xors the old block in from the second pass on; version 0x10 overwrites.
        with_xor = version != _VERSION_10 and pass_number > 0
        for slice_number in range(_SYNC_POINTS):
            # Argon2id is data-independent for the first two slices of the first pass only.
            addresses = None
            if pass_number == 0 and slice_number < _SYNC_POINTS // 2:
                addresses = [
                    _segment_addresses(
                        pass_number,
                        lane,
                        slice_number,
                        memory_blocks=memory_blocks,
                        iterations=iterations,
                        segment_length=segment_length,
                    )
                    for lane in range(parallelism)
                ]
            for lane in range(parallelism):
                lane_base = lane * lane_length
                first = 2 if pass_number == 0 and slice_number == 0 else 0
                for index in range(first, segment_length):
                    column = slice_number * segment_length + index
                    current = lane_base + column
                    previous = current - 1 if column else lane_base + lane_length - 1
                    if addresses is None:
                        pseudo_rand = memory[previous * _BLOCK_WORDS]
                    else:
                        pseudo_rand = addresses[lane][index]
                    ref_lane, ref_column = _reference_block(
                        pseudo_rand,
                        lane=lane,
                        index=index,
                        pass_number=pass_number,
                        slice_number=slice_number,
                        lanes=parallelism,
                        lane_length=lane_length,
                        segment_length=segment_length,
                    )
                    _compress_into(
                        memory,
                        previous,
                        ref_lane * lane_length + ref_column,
                        current,
                        with_xor,
                    )


def _hash_prime(data: bytes, out_len: int) -> bytes:
    """Variable-length hash H' over LE32(out_len) || data (RFC 9106, section 3.3)."""
    prefixed = struct.pack("<I", out_len) + data
    if out_len <= 64:
        return hashlib.blake2b(prefixed, digest_size=out_len).digest()
    # Longer outputs chain 64-byte digests, keeping only the first 32 bytes of each but the last.
    out = bytearray()
    digest = hashlib.blake2b(prefixed, digest_size=64).digest()
    chains = (out_len + 31) // 32 - 2
    for _ in range(chains - 1):
        out += digest[:32]
        digest = hashlib.blake2b(digest, digest_size=64).digest()
    out += digest[:32]
    out += hashlib.blake2b(digest, digest_size=out_len - 32 * chains).digest()
    return bytes(out)


def _pre_hash(
    password: bytes,
    salt: bytes,
    key: bytes,
    data: bytes,
    *,
    memory_kib: int,
    iterations: int,
    parallelism: int,
    version: int,
    out_len: int,
) -> bytes:
    """Return H_0 (RFC 9106, Figure 1); empty inputs are absent but keep their length field."""
    hasher = hashlib.blake2b(
        struct.pack("<6I", parallelism, out_len, memory_kib, iterations, version, _TYPE_ARGON2ID),
        digest_size=64,
    )
    for part in (password, salt, key, data):
        hasher.update(struct.pack("<I", len(part)) + bytes(part))
    return hasher.digest()


def _finalize(
    memory: array[int], *, parallelism: int, lane_length: int, out_len: int
) -> bytes:
    """Xor the last column of every lane and derive the tag (section 3.2, steps 7-8)."""
    final = [0] * _BLOCK_WORDS
    for lane in range(parallelism):
        offset = (lane * lane_length + lane_length - 1) * _BLOCK_WORDS
        final = [
            a ^ b for a, b in zip(final, memory[offset : offset + _BLOCK_WORDS], strict=True)
        ]
    return _hash_prime(struct.pack("<128Q", *final), out_len)
