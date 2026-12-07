"""Self-contained hash formats (Phase 12): strict parsing and verification.

Eighteen formats carry their salt and parameters inside the hash string, so
auditing them means parsing the target once and verifying each candidate
against it. ``specs/004-hash-format-expansion/contracts/formats.md`` pins the
accepted shape, the limits, and the exact message text of every rejection;
the Rust backend mirrors that contract and this module is validated against
the same vector file.

Input syntax follows hashcat wherever hashcat defines a mode, with the
constructions taken from its module and kernel sources and from the format
owners' references (RFC 9106 for Argon2id, the Openwall yescrypt reference,
Microsoft's ``PasswordHasher`` for ASP.NET Identity V3). The two memory-hard
ports live in :mod:`hash_cracker.argon2` and :mod:`hash_cracker.yescrypt`.

Constructions were reproduced against the published example hashes (password
``hashcat``; ``hashcat!`` for the WPA capture).
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

# Key-derivation working memory the tool will allocate at most (scrypt,
# yescrypt, Argon2id). Anything larger is refused before it runs.
MAX_KDF_MEMORY_BYTES = 1_073_741_824
# Largest PBKDF2 iteration count accepted from a stored hash.
MAX_ITERATIONS = 10_000_000

_MD4: Callable[[bytes], bytes] | None = None
_DES: Callable[[bytes, bytes], bytes] | None = None


def _nt_hash(candidate: str) -> bytes:
    """Return the NT hash (MD4 over UTF-16LE) of ``candidate``."""
    global _MD4
    if _MD4 is None:
        # Imported here: hashing imports the registry that imports this module.
        from .hashing import _MD4_DIGEST

        _MD4 = _MD4_DIGEST
    return _MD4(candidate.encode("utf-16-le"))


class FormatError(ValueError):
    """A self-contained hash string is malformed or uses unsupported values.

    ``algorithm`` names the format whose parser rejected the string and
    ``reason`` is the contract message text; callers turn it into
    ``The hash value is not a valid {label} hash: {reason}.``
    """

    def __init__(self, algorithm: str, reason: str) -> None:
        super().__init__(reason)
        self.algorithm = algorithm
        self.reason = reason


# --- shared primitives ----------------------------------------------------


def _is_hex(text: str) -> bool:
    return bool(text) and all(c in "0123456789abcdefABCDEF" for c in text)


def _is_ascii_digits(text: str) -> bool:
    return bool(text) and text.isascii() and text.isdigit()


def _b64_standard(text: str) -> bytes:
    """Decode canonical padded standard base64; raise ValueError otherwise."""
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw) != text.encode("ascii"):
        raise ValueError("not canonical base64")
    return raw


def _rc4(key: bytes, data: bytes) -> bytes:
    """Return RC4(key, data) (the stream cipher is its own inverse)."""
    schedule = list(range(256))
    j = 0
    for i in range(256):
        j = (j + schedule[i] + key[i % len(key)]) & 0xFF
        schedule[i], schedule[j] = schedule[j], schedule[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + schedule[i]) & 0xFF
        schedule[i], schedule[j] = schedule[j], schedule[i]
        out.append(byte ^ schedule[(schedule[i] + schedule[j]) & 0xFF])
    return bytes(out)


def _hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def _utf8(candidate: str) -> bytes:
    return candidate.encode("utf-8")


# --- PBKDF2-HMAC-SHA1/256/512 (hashcat 12000/10900/12100) ------------------


def _parse_pbkdf2(algorithm: str, text: str) -> tuple[str, int, bytes, bytes]:
    prf = {"pbkdf2_sha1": "sha1", "pbkdf2_sha256": "sha256", "pbkdf2_sha512": "sha512"}[algorithm]
    fields = text.split(":")
    if len(fields) != 4 or fields[0] != prf:
        raise FormatError(
            algorithm, f"expected the shape {prf}:<iterations>:<base64 salt>:<base64 digest>"
        )
    if not _is_ascii_digits(fields[1]):
        raise FormatError(
            algorithm, f"expected the shape {prf}:<iterations>:<base64 salt>:<base64 digest>"
        )
    if not 1 <= int(fields[1]) <= MAX_ITERATIONS:
        raise FormatError(algorithm, "the iteration count must be between 1 and 10000000")
    try:
        salt = _b64_standard(fields[2])
        digest = _b64_standard(fields[3])
    except ValueError:
        raise FormatError(algorithm, "the salt or digest is not valid base64") from None
    if not 1 <= len(salt) <= 64:
        raise FormatError(algorithm, "the salt must be 1-64 bytes")
    if not 1 <= len(digest) <= 64:
        raise FormatError(algorithm, "the digest must be 1-64 bytes")
    return prf, int(fields[1]), salt, digest


def _verify_pbkdf2(candidate: str, params: tuple[str, int, bytes, bytes]) -> bool:
    prf, iterations, salt, digest = params
    computed = hashlib.pbkdf2_hmac(prf, _utf8(candidate), salt, iterations, dklen=len(digest))
    return hmac.compare_digest(computed, digest)


# --- Django (PBKDF2-SHA256, hashcat 10000; SHA-1, hashcat 124) --------------


def _parse_django_pbkdf2(text: str) -> tuple[int, bytes, bytes]:
    algorithm = "django_pbkdf2_sha256"
    fields = text.split("$")
    if len(fields) != 4 or fields[0] != "pbkdf2_sha256":
        raise FormatError(
            algorithm, "expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>"
        )
    if not _is_ascii_digits(fields[1]):
        raise FormatError(
            algorithm, "expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>"
        )
    if not 1 <= int(fields[1]) <= MAX_ITERATIONS:
        raise FormatError(algorithm, "the iteration count must be between 1 and 10000000")
    if not 1 <= len(fields[2]) <= 64 or ":" in fields[2]:
        raise FormatError(algorithm, "the salt must be 1-64 characters")
    try:
        digest = _b64_standard(fields[3])
    except ValueError:
        raise FormatError(algorithm, "the digest is not valid base64") from None
    if len(digest) != 32:
        raise FormatError(algorithm, "the digest must be 32 bytes")
    return int(fields[1]), fields[2].encode("utf-8"), digest


def _verify_django_pbkdf2(candidate: str, params: tuple[int, bytes, bytes]) -> bool:
    iterations, salt, digest = params
    computed = hashlib.pbkdf2_hmac(
        "sha256", _utf8(candidate), salt, iterations, dklen=len(digest)
    )
    return hmac.compare_digest(computed, digest)


def _parse_django_sha1(text: str) -> tuple[bytes, bytes]:
    algorithm = "django_sha1"
    fields = text.split("$")
    if len(fields) != 3 or fields[0] != "sha1":
        raise FormatError(algorithm, "expected the shape sha1$<salt>$<40 hexadecimal characters>")
    if not 1 <= len(fields[1]) <= 64 or ":" in fields[1]:
        raise FormatError(algorithm, "the salt must be 1-64 characters")
    if len(fields[2]) != 40 or not _is_hex(fields[2]):
        raise FormatError(algorithm, "the digest must be 40 hexadecimal characters")
    return fields[1].encode("utf-8"), bytes.fromhex(fields[2])


def _verify_django_sha1(candidate: str, params: tuple[bytes, bytes]) -> bool:
    salt, digest = params
    return hmac.compare_digest(hashlib.sha1(salt + _utf8(candidate)).digest(), digest)


# --- Drupal 7 (hashcat 7900) ----------------------------------------------

_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_ITOA64_SET = frozenset(_ITOA64)


def _parse_drupal7(text: str) -> tuple[int, bytes, str]:
    algorithm = "drupal7"
    if (
        len(text) != 55
        or not text.startswith("$S$")
        or any(c not in _ITOA64_SET for c in text[3:])
    ):
        raise FormatError(
            algorithm, "expected the shape $S$<rounds><8-character salt><43-character hash>"
        )
    log2_rounds = _ITOA64.index(text[3])
    if log2_rounds > 30:
        raise FormatError(algorithm, "the iteration character must encode at most 2**30 rounds")
    return 1 << log2_rounds, text[4:12].encode("utf-8"), text[12:]


def _verify_drupal7(candidate: str, params: tuple[int, bytes, str]) -> bool:
    rounds, salt, stored = params
    password = _utf8(candidate)
    digest = hashlib.sha512(salt + password).digest()
    for _ in range(rounds):
        digest = hashlib.sha512(digest + password).digest()
    return hmac.compare_digest(_itoa64_encode(digest)[:43], stored)


def _itoa64_encode(data: bytes) -> str:
    """Encode bytes little-endian, six bits per itoa64 character (Drupal)."""
    out = []
    i = 0
    while i < len(data):
        value = data[i]
        i += 1
        out.append(_ITOA64[value & 0x3F])
        if i < len(data):
            value |= data[i] << 8
            out.append(_ITOA64[(value >> 6) & 0x3F])
            i += 1
            if i < len(data):
                value |= data[i] << 16
                out.append(_ITOA64[(value >> 12) & 0x3F])
                out.append(_ITOA64[(value >> 18) & 0x3F])
                i += 1
    return "".join(out)


# --- Joomla (hashcat 11) ---------------------------------------------------


def _parse_joomla(text: str) -> tuple[bytes, str]:
    algorithm = "joomla"
    digest, separator, salt = text.partition(":")
    if not separator or len(digest) != 32 or not _is_hex(digest):
        raise FormatError(algorithm, "expected the shape <32 hexadecimal characters>:<salt>")
    if not 1 <= len(salt) <= 64 or ":" in salt:
        raise FormatError(algorithm, "the salt must be 1-64 characters")
    return bytes.fromhex(digest), salt


def _verify_joomla(candidate: str, params: tuple[bytes, str]) -> bool:
    digest, salt = params
    computed = hashlib.md5(_utf8(candidate) + salt.encode("utf-8")).digest()
    return hmac.compare_digest(computed, digest)


# --- ASP.NET Identity V3 (PBKDF2-HMAC-SHA1/256/512; no native mode) --------------------------------

_ASPNET_PRF = {0: "sha1", 1: "sha256", 2: "sha512"}


def _parse_aspnet(text: str) -> tuple[str, int, bytes, bytes]:
    algorithm = "aspnet_identity_v3"
    if not text.startswith("AQ"):
        raise FormatError(
            algorithm, "expected a base64 string starting with AQ (the 0x01 format marker)"
        )
    try:
        blob = _b64_standard(text)
    except ValueError:
        raise FormatError(algorithm, "the payload is not valid base64") from None
    if len(blob) < 13 or blob[0] != 0x01:
        raise FormatError(algorithm, "the format marker must be 0x01")
    prf_id = int.from_bytes(blob[1:5], "big")
    iterations = int.from_bytes(blob[5:9], "big")
    salt_length = int.from_bytes(blob[9:13], "big")
    if prf_id not in _ASPNET_PRF:
        raise FormatError(
            algorithm,
            "the pseudo-random function must be 0 (HMAC-SHA1), 1 (HMAC-SHA256), "
            "or 2 (HMAC-SHA512)",
        )
    if not 1 <= iterations <= MAX_ITERATIONS:
        raise FormatError(algorithm, "the iteration count must be between 1 and 10000000")
    if salt_length < 16:
        raise FormatError(algorithm, "the salt must be at least 16 bytes")
    if len(blob) < 13 + salt_length:
        raise FormatError(algorithm, "the declared salt length does not fit the payload")
    if len(blob) - 13 - salt_length < 16:
        raise FormatError(algorithm, "the subkey must be at least 16 bytes")
    return (
        _ASPNET_PRF[prf_id],
        iterations,
        blob[13 : 13 + salt_length],
        blob[13 + salt_length :],
    )


def _verify_aspnet(candidate: str, params: tuple[str, int, bytes, bytes]) -> bool:
    prf, iterations, salt, subkey = params
    computed = hashlib.pbkdf2_hmac(prf, _utf8(candidate), salt, iterations, dklen=len(subkey))
    return hmac.compare_digest(computed, subkey)


# --- scrypt (hashcat 8900) -------------------------------------------------


def _parse_scrypt(text: str) -> tuple[int, int, int, bytes, bytes]:
    algorithm = "scrypt"
    fields = text.split(":")
    if len(fields) != 6 or fields[0] != "SCRYPT":
        raise FormatError(
            algorithm, "expected the shape SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>"
        )
    if not all(_is_ascii_digits(digit_field) for digit_field in fields[1:4]):
        raise FormatError(
            algorithm, "expected the shape SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>"
        )
    n, r, p = int(fields[1]), int(fields[2]), int(fields[3])
    if n < 2 or n & (n - 1):
        raise FormatError(algorithm, "N must be a power of two of at least 2")
    if r < 1 or p < 1:
        raise FormatError(algorithm, "r and p must be at least 1")
    try:
        salt = _b64_standard(fields[4])
        digest = _b64_standard(fields[5])
    except ValueError:
        raise FormatError(algorithm, "the salt or digest is not valid base64") from None
    if not 1 <= len(salt) <= 64:
        raise FormatError(algorithm, "the salt must be 1-64 bytes")
    if not 1 <= len(digest) <= 64:
        raise FormatError(algorithm, "the digest must be 1-64 bytes")
    # The working set scrypt allocates (the reference's V, B, and XY): this
    # is also exactly what OpenSSL checks its maxmem against.
    memory = 128 * n * r + 128 * r * p + 256 * r
    if memory > MAX_KDF_MEMORY_BYTES:
        raise FormatError(
            algorithm,
            f"the parameters need {memory} bytes of memory, above the "
            f"{MAX_KDF_MEMORY_BYTES}-byte limit",
        )
    return n, r, p, salt, digest


def _verify_scrypt(candidate: str, params: tuple[int, int, int, bytes, bytes]) -> bool:
    n, r, p, salt, digest = params
    computed = hashlib.scrypt(
        _utf8(candidate), salt=salt, n=n, r=r, p=p, dklen=len(digest), maxmem=MAX_KDF_MEMORY_BYTES
    )
    return hmac.compare_digest(computed, digest)


# --- Argon2id (hashcat 34000) and yescrypt (hashcat 36100) -----------------


def _parse_argon2id(text: str) -> Any:
    from .argon2 import Argon2FormatError, parse_argon2id

    try:
        return parse_argon2id(text)
    except Argon2FormatError as exc:
        raise FormatError("argon2id", str(exc)) from exc


def _verify_argon2id(candidate: str, params: Any) -> bool:
    from .argon2 import argon2id_verify

    return argon2id_verify(candidate, params)


def _yescrypt_reason(message: str) -> str:
    """Collapse a yescrypt module error to the contract reason (formats.md §4)."""
    if message.startswith("expected the shape") or "must start with" in message or (
        "must have the form" in message
    ):
        return "expected the shape $y$<params>$<salt>$<digest>"
    if "ROM (NROM)" in message:
        return "ROM (NROM) parameters are not supported"
    if "working memory" in message:
        digits = re.search(r"need ([0-9,]+) bytes", message)
        amount = digits.group(1).replace(",", "") if digits else "1073741824"
        return (
            f"the parameters need {amount} bytes of memory, "
            "above the 1073741824-byte limit"
        )
    if ("salt" in message or "digest" in message) and (
        "invalid character" in message or "not canonically encoded" in message
    ):
        return "the salt or digest is not valid crypt base64"
    if ("salt" in message or "digest" in message) and (
        "invalid character" in message or "not canonically encoded" in message
    ):
        return "the salt or digest is not valid crypt base64"
    if "salt" in message and ("1..64" in message or "is truncated" in message):
        return "the salt must be 1-64 bytes"
    if "digest" in message and ("32 bytes" in message or "is truncated" in message):
        return "the digest must be 32 bytes"
    return "invalid parameter string"


def _parse_yescrypt(text: str) -> Any:
    from .yescrypt import YescryptFormatError, parse_yescrypt

    try:
        return parse_yescrypt(text)
    except YescryptFormatError as exc:
        raise FormatError("yescrypt", _yescrypt_reason(str(exc))) from exc


def _verify_yescrypt(candidate: str, params: Any) -> bool:
    from .yescrypt import yescrypt_verify

    return yescrypt_verify(candidate, params)


# --- md5crypt (hashcat 500) and sha256crypt (hashcat 7400) -----------------

_CRYPT_SHAPES = {
    "md5crypt": (
        re.compile(r"^\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$"),
        "expected $1$<salt of 1-8 characters>$<22-character digest>",
    ),
    "sha256crypt": (
        re.compile(r"^\$5\$(rounds=[0-9]+\$)?[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{43}$"),
        "expected $5$[rounds=N$]<salt of up to 16 characters>$<43-character digest>",
    ),
}


def _parse_crypt(algorithm: str, text: str) -> str:
    shape, reason = _CRYPT_SHAPES[algorithm]
    if not shape.match(text):
        raise FormatError(algorithm, reason)
    return text


def _verify_crypt(algorithm: str, candidate: str, stored: str) -> bool:
    # Imported here: hashing imports the registry that imports this module.
    from .hashing import crypt_verify

    return crypt_verify(algorithm, candidate, stored)


# --- NetNTLMv1 (hashcat 5500) and NetNTLMv2 (hashcat 5600) -----------------

_NETNTLM_SHAPES = {
    "netntlmv1": "user::domain:<client challenge>:<48-hex response>:<16-hex challenge>",
    "netntlmv2": "user::domain:<16-hex challenge>:<32-hex digest>:<hex blob>",
}


def _netntlm_fields(algorithm: str, text: str) -> list[str]:
    fields = text.split(":")
    if len(fields) != 6 or fields[1] != "":
        raise FormatError(
            algorithm, f"expected the shape {_NETNTLM_SHAPES[algorithm]}"
        )
    if len(fields[0]) > 256 or len(fields[2]) > 256:
        raise FormatError(
            algorithm,
            "the username must be at most 256 characters and the domain at most 256 characters",
        )
    return fields


def _parse_netntlmv1(text: str) -> tuple[bytes, bytes]:
    algorithm = "netntlmv1"
    fields = _netntlm_fields(algorithm, text)
    client = fields[3]
    if (client and not _is_hex(client)) or len(client) % 2 or len(client) > 48:
        raise FormatError(
            algorithm,
            "the client challenge must be 0 or an even number of up to 48 hexadecimal characters",
        )
    if len(fields[4]) != 48 or not _is_hex(fields[4]):
        raise FormatError(algorithm, "the response must be 48 hexadecimal characters")
    if len(fields[5]) != 16 or not _is_hex(fields[5]):
        raise FormatError(algorithm, "the challenge must be 16 hexadecimal characters")
    client_bytes = bytes.fromhex(client)
    challenge = bytes.fromhex(fields[5])
    if len(client_bytes) == 24 and not any(client_bytes[8:24]):
        # Extended session security: the DES plaintext is a hash of both
        # challenges (hashcat's "special case 2").
        challenge = hashlib.md5(challenge + client_bytes[:8]).digest()[:8]
    return challenge, bytes.fromhex(fields[4])


def _verify_netntlmv1(candidate: str, params: tuple[bytes, bytes]) -> bool:
    challenge, response = params
    # The NT hash zero-padded to 21 bytes is three DES keys, seven bytes each.
    keys = _nt_hash(candidate) + b"\x00" * 5
    computed = b"".join(_des_encrypt(keys[i : i + 7], challenge) for i in (0, 7, 14))
    return hmac.compare_digest(computed, response)


def _parse_netntlmv2(text: str) -> tuple[bytes, bytes, bytes, bytes]:
    algorithm = "netntlmv2"
    fields = _netntlm_fields(algorithm, text)
    if len(fields[3]) != 16 or not _is_hex(fields[3]):
        raise FormatError(algorithm, "the challenge must be 16 hexadecimal characters")
    if len(fields[4]) != 32 or not _is_hex(fields[4]):
        raise FormatError(algorithm, "the digest must be 32 hexadecimal characters")
    blob = fields[5]
    if not _is_hex(blob) or len(blob) % 2 or not 2 <= len(blob) <= 2048:
        raise FormatError(algorithm, "the blob must be 2-2048 hexadecimal characters")
    # The username is upper-cased for ASCII only (bytes.upper), then widened
    # to UTF-16LE byte by byte.
    identity = fields[0].encode("utf-8").upper() + fields[2].encode("utf-8")
    return (
        b"".join(bytes((byte, 0)) for byte in identity),
        bytes.fromhex(fields[3]),
        bytes.fromhex(blob),
        bytes.fromhex(fields[4]),
    )


def _verify_netntlmv2(candidate: str, params: tuple[bytes, bytes, bytes, bytes]) -> bool:
    identity, challenge, blob, digest = params
    key = _hmac_md5(_nt_hash(candidate), identity)
    return hmac.compare_digest(_hmac_md5(key, challenge + blob), digest)


def _des_encrypt(key: bytes, block: bytes) -> bytes:
    """Encrypt one 8-byte block with DES under a 7-byte key (Passlib's DES).

    Passlib wants the key in its raw seven-byte form: it inserts the parity
    bits itself.
    """
    global _DES
    if _DES is None:
        try:
            from passlib.crypto import des as passlib_des
        except Exception as exc:  # pragma: no cover - fallback path
            raise ValueError("NetNTLMv1 verification requires Passlib.") from exc
        _DES = passlib_des.des_encrypt_block
    return _DES(key, block)


# --- Kerberos 5 etype 23: TGS-REP (hashcat 13100), AS-REP (hashcat 18200) ---

# Key usage as four little-endian bytes: 2 for a TGS-REP enc-part, 8 for AS-REP.
_KERBEROS_USAGE = {"krb5tgs": b"\x02\x00\x00\x00", "krb5asrep": b"\x08\x00\x00\x00"}
_KERBEROS_SHAPES = {
    "krb5tgs": (
        "expected one of the shapes $krb5tgs$23$*user$realm$spn*$checksum$edata2, "
        "$krb5tgs$23$user$realm$checksum$edata2, $krb5tgs$23$checksum$edata2, "
        "or $krb5tgs$spn:checksum$edata2"
    ),
    "krb5asrep": (
        "expected one of the shapes $krb5asrep$23$user@realm:checksum$edata2, "
        "$krb5asrep$user@realm:checksum$edata2, or $krb5asrep$23$user$realm$checksum$edata2"
    ),
}


def _kerberos_fields(algorithm: str, parts: list[str]) -> tuple[str, str]:
    """Return (checksum, edata2) from one of the accepted ticket layouts."""
    if parts[2] == "23":
        if algorithm == "krb5tgs":
            # $krb5tgs$23$*user$realm$spn*$checksum$edata2 (Rubeus / Impacket)
            if len(parts) == 8 and parts[3].startswith("*") and parts[5].endswith("*"):
                return parts[6], parts[7]
            # $krb5tgs$23$user$realm$checksum$edata2
            if len(parts) == 7 and parts[4]:
                return parts[5], parts[6]
            # $krb5tgs$23$checksum$edata2
            if len(parts) == 5:
                return parts[3], parts[4]
        else:
            # $krb5asrep$23$user$realm$checksum$edata2
            if len(parts) == 7 and parts[4]:
                return parts[5], parts[6]
            # $krb5asrep$23$user@realm:checksum$edata2
            if len(parts) == 5 and ":" in parts[3]:
                return parts[3].rsplit(":", 1)[1], parts[4]
    # $krb5tgs$spn:checksum$edata2 and $krb5asrep$user@realm:checksum$edata2
    if len(parts) == 4 and ":" in parts[2]:
        return parts[2].rsplit(":", 1)[1], parts[3]
    raise FormatError(algorithm, _KERBEROS_SHAPES[algorithm])


def _parse_kerberos(algorithm: str, text: str) -> tuple[bytes, bytes, bytes]:
    parts = text.split("$")
    if len(parts) < 3 or parts[0] or parts[1] != algorithm:
        raise FormatError(algorithm, _KERBEROS_SHAPES[algorithm])
    checksum_text, edata2_text = _kerberos_fields(algorithm, parts)
    if len(checksum_text) != 32 or not _is_hex(checksum_text):
        raise FormatError(algorithm, "the checksum must be 32 hexadecimal characters")
    if (
        not _is_hex(edata2_text)
        or len(edata2_text) % 2
        or not 64 <= len(edata2_text) <= 16384
    ):
        raise FormatError(algorithm, "edata2 must be 64-16384 hexadecimal characters")
    return _KERBEROS_USAGE[algorithm], bytes.fromhex(checksum_text), bytes.fromhex(edata2_text)


def _verify_kerberos(candidate: str, params: tuple[bytes, bytes, bytes]) -> bool:
    usage, checksum, edata2 = params
    # k1 keys the checksum and, through the stored checksum, the RC4 key.
    k1 = _hmac_md5(_nt_hash(candidate), usage)
    plaintext = _rc4(_hmac_md5(k1, checksum), edata2)
    return hmac.compare_digest(_hmac_md5(k1, plaintext), checksum)


# --- WPA/WPA2 (hashcat 22000) ----------------------------------------------

_WPA_SHAPE = (
    "expected the shape WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>"
    "[*<anonce>*<eapol>*<message pair>]"
)
_WPA_FT_UNSUPPORTED = "802.11r Fast BSS Transition records (types 3 and 4) are not supported"
_WPA_CMAC_UNSUPPORTED = "AES-CMAC (key version 3) EAPOL records are not supported"
_WPA_KEY_VERSION_UNSUPPORTED = "the EAPOL key version must be 1 or 2"
_WPA_ROUNDS = 4096


@dataclass(frozen=True)
class WpaParams:
    kind: str
    mic: bytes
    mac_ap: bytes
    mac_sta: bytes
    essid: bytes
    message_pair: int
    anonce: bytes = b""
    frame_nonce: bytes = b""
    frame: bytes = b""
    key_version: int = 0


def _parse_wpa(text: str) -> WpaParams:
    algorithm = "wpa"
    fields = text.split("*")
    if len(fields) != 9 or fields[0] != "WPA":
        raise FormatError(algorithm, _WPA_SHAPE)
    if fields[1] in ("03", "04"):
        raise FormatError(algorithm, _WPA_FT_UNSUPPORTED)
    if fields[1] not in ("01", "02"):
        raise FormatError(algorithm, "the type must be 01 or 02")
    if len(fields[2]) != 32 or not _is_hex(fields[2]):
        raise FormatError(algorithm, "the MIC or PMKID must be 32 hexadecimal characters")
    if any(len(fields[i]) != 12 or not _is_hex(fields[i]) for i in (3, 4)):
        raise FormatError(algorithm, "the MAC addresses must be 12 hexadecimal characters each")
    essid = fields[5]
    if not _is_hex(essid) or len(essid) % 2 or not 2 <= len(essid) <= 64:
        raise FormatError(algorithm, "the ESSID must be 1-32 bytes")
    if fields[8] and (len(fields[8]) != 2 or not _is_hex(fields[8])):
        raise FormatError(algorithm, _WPA_SHAPE)
    params = WpaParams(
        kind=fields[1],
        mic=bytes.fromhex(fields[2]),
        mac_ap=bytes.fromhex(fields[3]),
        mac_sta=bytes.fromhex(fields[4]),
        essid=bytes.fromhex(essid),
        message_pair=int(fields[8], 16) if fields[8] else 0,
    )
    if fields[1] == "01":
        if fields[6] or fields[7]:
            raise FormatError(algorithm, _WPA_SHAPE)
        return params
    if len(fields[6]) != 64 or not _is_hex(fields[6]):
        raise FormatError(algorithm, "the ANonce must be 64 hexadecimal characters")
    frame = fields[7]
    if not _is_hex(frame) or len(frame) % 2 or not 32 <= len(frame) <= 512:
        raise FormatError(algorithm, "the EAPOL frame must be 16-256 bytes")
    frame_bytes = bytearray(bytes.fromhex(frame))
    key_version = int.from_bytes(frame_bytes[5:7], "big") & 3
    if key_version == 3:
        raise FormatError(algorithm, _WPA_CMAC_UNSUPPORTED)
    if key_version == 0:
        raise FormatError(algorithm, _WPA_KEY_VERSION_UNSUPPORTED)
    # The MIC is computed over the frame with its MIC field zeroed.
    if len(frame_bytes) >= 97:
        frame_bytes[81:97] = b"\x00" * 16
    return WpaParams(
        kind="02",
        mic=params.mic,
        mac_ap=params.mac_ap,
        mac_sta=params.mac_sta,
        essid=params.essid,
        message_pair=params.message_pair,
        anonce=bytes.fromhex(fields[6]),
        frame_nonce=bytes(frame_bytes[17:49]),
        frame=bytes(frame_bytes),
        key_version=key_version,
    )


def _verify_wpa(candidate: str, params: WpaParams) -> bool:
    password = _utf8(candidate)
    if not 8 <= len(password) <= 63:
        return False  # WPA passphrases are 8-63 bytes; anything else never matches
    pmk = hashlib.pbkdf2_hmac("sha1", password, params.essid, _WPA_ROUNDS, dklen=32)
    if params.kind == "01":
        digest_mod = hashlib.sha256 if params.message_pair & 0x02 else hashlib.sha1
        pmkid = hmac.new(
            pmk, b"PMK Name" + params.mac_ap + params.mac_sta, digest_mod
        ).digest()
        return hmac.compare_digest(pmkid[:16], params.mic)
    # The key expansion sorts both pairs, so it does not matter which nonce is
    # the ANonce, not even for M3 frames (message pairs 3 and 4), which carry
    # the ANonce in the frame and the SNonce in the line.
    macs = sorted((params.mac_sta, params.mac_ap))
    nonces = sorted((params.frame_nonce, params.anonce))
    ptk = hmac.new(
        pmk,
        b"Pairwise key expansion\x00" + macs[0] + macs[1] + nonces[0] + nonces[1] + b"\x00",
        hashlib.sha1,
    ).digest()[:16]
    digest_mod = hashlib.md5 if params.key_version == 1 else hashlib.sha1
    return hmac.compare_digest(
        hmac.new(ptk, params.frame, digest_mod).digest()[:16], params.mic
    )


# --- registry and detection -----------------------------------------------

_PARSERS: dict[str, Callable[[str], Any]] = {
    "md5crypt": functools.partial(_parse_crypt, "md5crypt"),
    "sha256crypt": functools.partial(_parse_crypt, "sha256crypt"),
    "yescrypt": _parse_yescrypt,
    "pbkdf2_sha1": functools.partial(_parse_pbkdf2, "pbkdf2_sha1"),
    "pbkdf2_sha256": functools.partial(_parse_pbkdf2, "pbkdf2_sha256"),
    "pbkdf2_sha512": functools.partial(_parse_pbkdf2, "pbkdf2_sha512"),
    "django_pbkdf2_sha256": _parse_django_pbkdf2,
    "django_sha1": _parse_django_sha1,
    "drupal7": _parse_drupal7,
    "joomla": _parse_joomla,
    "aspnet_identity_v3": _parse_aspnet,
    "scrypt": _parse_scrypt,
    "argon2id": _parse_argon2id,
    "netntlmv1": _parse_netntlmv1,
    "netntlmv2": _parse_netntlmv2,
    "krb5tgs": functools.partial(_parse_kerberos, "krb5tgs"),
    "krb5asrep": functools.partial(_parse_kerberos, "krb5asrep"),
    "wpa": _parse_wpa,
}

# The crypt(3) formats verify through their handler with the stored string.
_DIRECT_VERIFIERS: dict[str, Callable[[str, str], bool]] = {
    "md5crypt": functools.partial(_verify_crypt, "md5crypt"),
    "sha256crypt": functools.partial(_verify_crypt, "sha256crypt"),
}

_VERIFIERS: dict[str, Callable[[str, Any], bool]] = {
    "yescrypt": _verify_yescrypt,
    "pbkdf2_sha1": _verify_pbkdf2,
    "pbkdf2_sha256": _verify_pbkdf2,
    "pbkdf2_sha512": _verify_pbkdf2,
    "django_pbkdf2_sha256": _verify_django_pbkdf2,
    "django_sha1": _verify_django_sha1,
    "drupal7": _verify_drupal7,
    "joomla": _verify_joomla,
    "aspnet_identity_v3": _verify_aspnet,
    "scrypt": _verify_scrypt,
    "argon2id": _verify_argon2id,
    "netntlmv1": _verify_netntlmv1,
    "netntlmv2": _verify_netntlmv2,
    "krb5tgs": _verify_kerberos,
    "krb5asrep": _verify_kerberos,
    "wpa": _verify_wpa,
}

STRUCTURED_FORMATS = tuple(_PARSERS)

_JOOMLA_LOOKS_LIKE = re.compile(r"^[0-9a-fA-F]{32}:")


@functools.lru_cache(maxsize=4096)
def parse_target(algorithm: str, target: str) -> Any:
    """Strictly parse ``target`` as ``algorithm``; return its parsed parameters.

    Raises :class:`FormatError` with the contract reason for anything the
    format does not accept. Results are cached per process so verification
    never re-parses a target per candidate.
    """
    return _PARSERS[algorithm](target)


def verify_structured(candidate: str, algorithm: str, target: str) -> bool | None:
    """Verify ``candidate`` against a self-contained ``target``.

    Returns ``None`` when ``algorithm`` is not one of this module's formats,
    so callers can fall through to their own dispatch.
    """
    if algorithm in _DIRECT_VERIFIERS:
        return _DIRECT_VERIFIERS[algorithm](candidate, parse_target(algorithm, target))
    verifier = _VERIFIERS.get(algorithm)
    if verifier is None:
        return None
    return verifier(candidate, parse_target(algorithm, target))


def detect_structured(text: str) -> str | None:
    """Return the format whose strict parser accepts ``text``, or ``None``.

    A cheap pre-check routes each string to one parser
    (contracts/formats.md §3 Step 3); when that parser rejects the string its
    own :class:`FormatError` propagates so the operator sees the real reason.
    """
    for prefix, algorithm in (
        ("sha256:", "pbkdf2_sha256"),
        ("sha1:", "pbkdf2_sha1"),
        ("sha512:", "pbkdf2_sha512"),
        ("sha1$", "django_sha1"),
    ):
        if text.startswith(prefix):
            parse_target(algorithm, text)
            return algorithm
    if "::" in text:
        v2_error = None
        try:
            parse_target("netntlmv2", text)
        except FormatError as exc:
            v2_error = exc
        else:
            return "netntlmv2"
        try:
            parse_target("netntlmv1", text)
        except FormatError:
            # Neither parser accepts the string: report the NetNTLMv2 reason.
            raise v2_error from None
        return "netntlmv1"
    if _JOOMLA_LOOKS_LIKE.match(text):
        parse_target("joomla", text)
        return "joomla"
    if text.startswith("AQ"):
        parse_target("aspnet_identity_v3", text)
        return "aspnet_identity_v3"
    return None
