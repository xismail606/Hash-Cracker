"""Digest adapters for the supported audit algorithms.

MD5, SHA-1, SHA-224/256/384/512, SHA-512/224 or /256, and SHA3-256/512 use
Python's ``hashlib`` (via a prebuilt constructor table for the hot path).
NTLM is MD4 over UTF-16LE encoded input and MD4 (mode 900) is raw MD4 over the
UTF-8 bytes; both use ``hashlib.new("md4")`` when the local OpenSSL
provides it (validated once against an RFC 1320 vector) and the bundled
pure-Python MD4 otherwise, which is several times faster than Passlib's
wrappers. LM hashes come from Passlib's ``lmhash`` (pure-Python DES;
requires Passlib to be importable).

Verification is dispatched by format kind: fast and salted formats compare
digests, bcrypt/sha512crypt/phpass and the crypt(3) formats go to their
Passlib handler, and the self-contained Phase 12 formats are verified by
:mod:`hash_cracker.structured` against their parsed target.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable
from typing import Any

from .algorithms import SALTED_ALGORITHMS
from .structured import STRUCTURED_FORMATS, verify_structured

_ALGORITHM_MAP = {
    "md5": "md5",
    "sha1": "sha1",
    "sha224": "sha224",
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
    "sha512_224": "sha512_224",
    "sha512_256": "sha512_256",
    "sha3_256": "sha3_256",
    "sha3_512": "sha3_512",
}


def _hex_digest_func(constructor: Callable[..., Any]) -> Callable[[bytes], str]:
    def _hash(data: bytes) -> str:
        return constructor(data).hexdigest()

    return _hash


# Direct hashlib constructors per algorithm; ``hashlib.new(name)`` resolves a
# registry lookup on every call, so the hot path uses these instead. Names not
# exposed as module attributes (sha512_224/sha512_256) keep the new() path.
_DIGEST_FUNCS: dict[str, Callable[[bytes], str]] = {}
for _name in _ALGORITHM_MAP:
    _constructor = getattr(hashlib, _name, None)
    if _constructor is not None:
        _DIGEST_FUNCS[_name] = _hex_digest_func(_constructor)
    else:
        def _new_digest(data: bytes, _n: str = _name) -> str:
            return hashlib.new(_n, data).hexdigest()

        _DIGEST_FUNCS[_name] = _new_digest


def digest_bytes(data: bytes, algorithm: str) -> str | None:
    """Digest pre-encoded UTF-8 input, or ``None`` for non-fast formats.

    Covers only the unsalted hashlib formats (``_DIGEST_FUNCS``); callers
    fall back to :func:`hash_candidate` for NTLM/MD4/LM/RIPEMD-160 (which
    encode the candidate differently) and for salted/adaptive formats.
    """
    digest_func = _DIGEST_FUNCS.get(algorithm)
    return digest_func(data) if digest_func is not None else None


def hash_candidate(candidate: str, algorithm: str, salt: str | None = None) -> str:
    """Return the lowercase hexadecimal digest for one candidate string.

    The candidate is hashed exactly as written (no trimming) so dictionary
    entries keep the value stored in the wordlist. Salted formats combine
    ``candidate`` and ``salt`` per the registry's salt position; the salt is
    required for them and must not be supplied for unsalted formats.
    """
    digest_func = _DIGEST_FUNCS.get(algorithm)
    if digest_func is not None:
        if salt is not None:
            raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
        return digest_func(candidate.encode("utf-8"))
    if algorithm in SALTED_ALGORITHMS:
        if not salt:
            raise ValueError(f"Algorithm {algorithm!r} requires a salt.")
        base, position = SALTED_ALGORITHMS[algorithm]
        material = (
            f"{candidate}{salt}" if position == "pass_salt" else f"{salt}{candidate}"
        ).encode("utf-8")
        return _DIGEST_FUNCS[base](material)
    if algorithm == "ntlm":
        if salt is not None:
            raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
        return ntlm_hash(candidate)
    if algorithm == "md4":
        if salt is not None:
            raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
        return _MD4_DIGEST(candidate.encode("utf-8")).hex()
    if algorithm == "lm":
        if salt is not None:
            raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
        return lm_hash(candidate)
    if algorithm == "ripemd160":
        if salt is not None:
            raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
        from .ripemd160 import ripemd160_hex

        return ripemd160_hex(candidate.encode("utf-8"))
    raise ValueError(f"Unsupported algorithm: {algorithm!r}")


# --- NTLM and LM -------------------------------------------------------

_ADAPTIVE_HANDLERS: dict[str, Any]
_CRYPT_HANDLERS: dict[str, Any]

try:  # pragma: no cover - exercised only on interpreters where Passlib works
    from passlib.hash import bcrypt as _passlib_bcrypt
    from passlib.hash import lmhash as _passlib_lmhash
    from passlib.hash import md5_crypt as _passlib_md5crypt
    from passlib.hash import phpass as _passlib_phpass
    from passlib.hash import sha256_crypt as _passlib_sha256crypt
    from passlib.hash import sha512_crypt as _passlib_sha512crypt

    def lm_hash(candidate: str) -> str:
        """Return the full LAN Manager digest via Passlib (32 hex, lowercase).

        The digest concatenates the two 8-byte DES blocks derived from the
        candidate's first fourteen characters (uppercased, zero-padded). The
        first block depends solely on the first seven characters, so the
        16-hex hashcat form identifies passwords by their first seven
        characters while the 32-hex form covers fourteen.
        """
        return _passlib_lmhash.hash(candidate).lower()

except Exception:  # pragma: no cover - fallback path for Python 3.13+
    def lm_hash(candidate: str) -> str:
        """LM hashing requires Passlib; it is unavailable without it."""
        raise ValueError(
            "LM hashing requires Passlib, which could not be imported on this "
            "interpreter. Use MD4/NTLM/SHA family formats instead."
        )

    _ADAPTIVE_HANDLERS = {}
    _CRYPT_HANDLERS = {}

    def verify_candidate(candidate: str, algorithm: str, target: str, salt: str | None = None) -> bool:
        """Verify self-contained formats; the rest needs Passlib.

        The Phase 12 formats that do not depend on Passlib still verify here;
        everything else is unavailable without it on this interpreter.
        """
        structured = _verify_structured_target(candidate, algorithm, target, salt)
        if structured is not None:
            return structured
        raise ValueError(
            "Adaptive formats require Passlib, which could not be imported on "
            "this interpreter."
        )


def _verify_structured_target(
    candidate: str, algorithm: str, target: str, salt: str | None
) -> bool | None:
    """Verify a self-contained target, or ``None`` for any other format."""
    if algorithm not in STRUCTURED_FORMATS:
        return None
    if salt is not None:
        raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
    return verify_structured(candidate, algorithm, target)


def _md4_hex(data: bytes) -> str:  # pragma: no cover - exercised by fallback
    """Compute an MD4 digest with a compact pure-Python implementation."""
    return _md4_digest(data).hex()


def _md4_digest(data: bytes) -> bytes:
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a0, b0, c0, d0 = state
    for offset in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[offset:offset + 64])
        a, b, c, d = a0, b0, c0, d0
        for k in range(16):  # Round 1: shifts cycle 3, 7, 11, 19
            a = _rol((a + _f(b, c, d) + x[k]) & 0xFFFFFFFF, (3, 7, 11, 19)[k % 4])
            a, d, c, b = d, c, b, a
        for k in range(16):  # Round 2: word order 0,4,8,12.. shifts cycle 3, 5, 9, 13
            i = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)[k]
            a = _rol((a + _g(b, c, d) + x[i] + 0x5A827999) & 0xFFFFFFFF, (3, 5, 9, 13)[k % 4])
            a, d, c, b = d, c, b, a
        for k in range(16):  # Round 3: word order 0,8,4,12.. shifts cycle 3, 9, 11, 15
            i = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[k]
            a = _rol((a + _h(b, c, d) + x[i] + 0x6ED9EBA1) & 0xFFFFFFFF, (3, 9, 11, 15)[k % 4])
            a, d, c, b = d, c, b, a
        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF
    return struct.pack("<4I", a0, b0, c0, d0)


def _best_md4_digest() -> Callable[[bytes], bytes]:
    """Pick the fastest validated MD4 available.

    OpenSSL 3 usually removed MD4 from hashlib; where ``hashlib.new("md4")``
    works (and reproduces an RFC 1320 vector) it is ~20x faster than the
    pure-Python implementation, so it is preferred and validated once here.
    """
    try:
        if hashlib.new("md4", b"abc").hexdigest() == "a448017aaf21d8525fc10ae87aa6729d":
            def hashlib_md4(data: bytes) -> bytes:
                return hashlib.new("md4", data).digest()

            return hashlib_md4
    except Exception:  # pragma: no cover - OpenSSL 3 default configuration
        pass
    return _md4_digest


_MD4_DIGEST = _best_md4_digest()


def ntlm_hash(candidate: str) -> str:
    """Return the NTLM digest: MD4 over the UTF-16LE encoded candidate."""
    return _MD4_DIGEST(candidate.encode("utf-16-le")).hex()


def _f(x: int, y: int, z: int) -> int:
    return (x & y) | (~x & z) & 0xFFFFFFFF


def _g(x: int, y: int, z: int) -> int:
    return (x & y) | (x & z) | (y & z)


def _h(x: int, y: int, z: int) -> int:
    return x ^ y ^ z


def _rol(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


# --- Adaptive formats (bcrypt, sha512crypt, phpass) --------------------

if "_ADAPTIVE_HANDLERS" not in globals():
    _ADAPTIVE_HANDLERS = {
        "bcrypt": _passlib_bcrypt,
        "sha512crypt": _passlib_sha512crypt,
        "phpass": _passlib_phpass,
    }
    _CRYPT_HANDLERS = {
        "md5crypt": _passlib_md5crypt,
        "sha256crypt": _passlib_sha256crypt,
    }

    def verify_candidate(candidate: str, algorithm: str, target: str, salt: str | None = None) -> bool:
        """Return True when ``candidate`` verifies against ``target``.

        Unsalted and salted fast formats compare digests; adaptive formats
        delegate to the Passlib handler's verify (its embedded salt and cost
        are taken from the stored hash string); the self-contained Phase 12
        formats go to :func:`hash_cracker.structured.verify_structured`.
        """
        structured = _verify_structured_target(candidate, algorithm, target, salt)
        if structured is not None:
            return structured
        if algorithm in _ADAPTIVE_HANDLERS:
            if salt is not None:
                raise ValueError(f"Algorithm {algorithm!r} does not take a salt.")
            handler = _ADAPTIVE_HANDLERS[algorithm]
            try:
                return bool(handler.verify(candidate, target))
            except (ValueError, TypeError):
                return False
        digest = hash_candidate(candidate, algorithm, salt)
        if algorithm == "lm" and len(target) == 16:
            # 16-hex LM targets compare the first DES block only, matching
            # hashcat mode 3000 semantics (first seven characters).
            return digest[:16] == target
        return digest == target


def crypt_verify(algorithm: str, candidate: str, stored: str) -> bool:
    """Verify a stored crypt(3) md5crypt or sha256crypt string with Passlib.

    Called by :mod:`hash_cracker.structured`, which has already checked the
    stored string's shape; Passlib reads the salt and the cost from it.
    """
    handler = _CRYPT_HANDLERS.get(algorithm)
    if handler is None:
        raise ValueError(
            "md5crypt and sha256crypt verification require Passlib, which "
            "could not be imported on this interpreter."
        )
    try:
        return bool(handler.verify(candidate, stored))
    except (ValueError, TypeError):
        return False
