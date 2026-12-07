"""Hash structure analysis and algorithm selection.

The registry names 43 formats in three kinds. ``fast`` formats (MD5, NTLM,
SHA family, ...) take a bare hexadecimal digest; several share one shape, so
structure alone cannot tell them apart and callers must ask the operator to
choose explicitly. ``salted`` formats need a separately supplied salt and are
selected by name. ``adaptive`` formats embed their salt and cost inside the
stored hash string, which is the target as written: bcrypt, sha512crypt and
phpass are recognized by prefix alone, the Phase 12 formats are recognized by
prefix or by a structure detector and are validated strictly before an audit.

``specs/004-hash-format-expansion/contracts/formats.md`` is the contract for
identification order, the accepted shapes, and every rejection message; the
Rust backend mirrors it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .structured import (
    STRUCTURED_FORMATS,
    FormatError,
    detect_structured,
    parse_target,
)

ALGORITHM_NAMES = (
    "md5",
    "sha256",
    "ntlm",
    "sha1",
    "sha224",
    "sha384",
    "sha512",
    "md4",
    "lm",
    "md5_pass_salt",
    "md5_salt_pass",
    "sha1_pass_salt",
    "sha1_salt_pass",
    "sha256_pass_salt",
    "sha256_salt_pass",
    "sha512_pass_salt",
    "sha512_salt_pass",
    "sha512_224",
    "sha512_256",
    "ripemd160",
    "bcrypt",
    "sha512crypt",
    "phpass",
    "sha3_256",
    "sha3_512",
    "md5crypt",
    "sha256crypt",
    "yescrypt",
    "pbkdf2_sha1",
    "pbkdf2_sha256",
    "pbkdf2_sha512",
    "django_pbkdf2_sha256",
    "django_sha1",
    "drupal7",
    "joomla",
    "aspnet_identity_v3",
    "scrypt",
    "argon2id",
    "netntlmv1",
    "netntlmv2",
    "krb5tgs",
    "krb5asrep",
    "wpa",
)

# Human-readable labels for interface selects (dashboard, docs).
ALGORITHM_LABELS = {
    "md5": "MD5",
    "sha256": "SHA-256",
    "ntlm": "NTLM",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "md4": "MD4",
    "lm": "LM",
    "md5_pass_salt": "md5($pass.$salt)",
    "md5_salt_pass": "md5($salt.$pass)",
    "sha1_pass_salt": "sha1($pass.$salt)",
    "sha1_salt_pass": "sha1($salt.$pass)",
    "sha256_pass_salt": "sha256($pass.$salt)",
    "sha256_salt_pass": "sha256($salt.$pass)",
    "sha512_pass_salt": "sha512($pass.$salt)",
    "sha512_salt_pass": "sha512($salt.$pass)",
    "sha512_224": "SHA-512/224",
    "sha512_256": "SHA-512/256",
    "ripemd160": "RIPEMD-160",
    "bcrypt": "bcrypt",
    "sha512crypt": "sha512crypt",
    "phpass": "phpass",
    "sha3_256": "SHA3-256",
    "sha3_512": "SHA3-512",
    "md5crypt": "md5crypt",
    "sha256crypt": "sha256crypt",
    "yescrypt": "yescrypt",
    "pbkdf2_sha1": "PBKDF2-HMAC-SHA1",
    "pbkdf2_sha256": "PBKDF2-HMAC-SHA256",
    "pbkdf2_sha512": "PBKDF2-HMAC-SHA512",
    "django_pbkdf2_sha256": "Django (PBKDF2-SHA256)",
    "django_sha1": "Django (SHA-1)",
    "drupal7": "Drupal 7",
    "joomla": "Joomla",
    "aspnet_identity_v3": "ASP.NET Identity V3",
    "scrypt": "scrypt",
    "argon2id": "Argon2id",
    "netntlmv1": "NetNTLMv1",
    "netntlmv2": "NetNTLMv2",
    "krb5tgs": "Kerberos 5 TGS-REP (etype 23)",
    "krb5asrep": "Kerberos 5 AS-REP (etype 23)",
    "wpa": "WPA/WPA2 (PMKID/EAPOL)",
}

# Digest length in hexadecimal characters per supported algorithm.
ALGORITHM_LENGTHS = {
    "md5": 32,
    "sha256": 64,
    "ntlm": 32,
    "sha1": 40,
    "sha224": 56,
    "sha384": 96,
    "sha512": 128,
    "md4": 32,
    "lm": 16,
    "md5_pass_salt": 32,
    "md5_salt_pass": 32,
    "sha1_pass_salt": 40,
    "sha1_salt_pass": 40,
    "sha256_pass_salt": 64,
    "sha256_salt_pass": 64,
    "sha512_pass_salt": 128,
    "sha512_salt_pass": 128,
    "sha512_224": 56,
    "sha512_256": 64,
    "ripemd160": 40,
    "sha3_256": 64,
    "sha3_512": 128,
}

# Formats that accept more than one target length. LM accepts the hashcat
# first-block digest (16 hex, identifies the first seven password characters)
# or the full two-block digest (32 hex, identifies the first fourteen).
ALGORITHM_LENGTH_VARIANTS = {
    "lm": (16, 32),
}


def accepted_lengths(algorithm: str) -> tuple[int, ...]:
    """Return the hexadecimal target lengths ``algorithm`` accepts."""
    return ALGORITHM_LENGTH_VARIANTS.get(algorithm, (ALGORITHM_LENGTHS[algorithm],))


# Algorithms compatible with each hexadecimal digest length. Note that a
# 32-character shape maps to four supported algorithms (MD5, NTLM, MD4, and
# the full 32-hex LM digest). Salted formats are selected explicitly by name
# (shape identification lists only the unsalted base formats). SHA3-256 joins
# the 64-hex group and SHA3-512 the 128-hex group, so both stay ambiguous.
ALGORITHMS_BY_LENGTH = {
    16: ("lm",),
    32: ("md5", "ntlm", "md4", "lm"),
    40: ("sha1", "ripemd160"),
    56: ("sha224", "sha512_224"),
    64: ("sha256", "sha512_256", "sha3_256"),
    96: ("sha384",),
    128: ("sha512", "sha3_512"),
}

# Salted formats: name -> (base digest algorithm, salt position relative to
# the candidate). hashcat modes: md5_pass_salt=10, md5_salt_pass=20,
# sha1_pass_salt=110, sha1_salt_pass=120, sha256_pass_salt=1410,
# sha256_salt_pass=1420, sha512_pass_salt=1710, sha512_salt_pass=1720.
SALTED_ALGORITHMS = {
    "md5_pass_salt": ("md5", "pass_salt"),
    "md5_salt_pass": ("md5", "salt_pass"),
    "sha1_pass_salt": ("sha1", "pass_salt"),
    "sha1_salt_pass": ("sha1", "salt_pass"),
    "sha256_pass_salt": ("sha256", "pass_salt"),
    "sha256_salt_pass": ("sha256", "salt_pass"),
    "sha512_pass_salt": ("sha512", "pass_salt"),
    "sha512_salt_pass": ("sha512", "salt_pass"),
}


def is_salted(algorithm: str) -> bool:
    """Return True when the algorithm needs a user-supplied salt."""
    return algorithm in SALTED_ALGORITHMS


# The original adaptive formats: the target is the full hash string (not a
# bare digest), verification is order-of-magnitude slower, and the stored
# string is taken as written with no structural check.
ADAPTIVE_ALGORITHMS = {
    "bcrypt": "$2",
    "sha512crypt": "$6$",
    "phpass": "$P$",
}


def is_adaptive(algorithm: str) -> bool:
    """Return True when the target is the full stored hash string.

    Covers the three original adaptive formats and the 18 self-contained
    formats of :mod:`hash_cracker.structured`; neither takes a salt and both
    are audited by verifying each candidate against the target string.
    """
    return algorithm in ADAPTIVE_ALGORITHMS or algorithm in STRUCTURED_FORMATS


# Families, in display order: name -> label.
FAMILIES = (
    ("common", "Common hashes"),
    ("salted", "Salted fast hashes"),
    ("password_hashing", "Password hashing (KDF)"),
    ("windows", "Windows"),
    ("linux", "Linux / Unix"),
    ("web", "Web applications"),
    ("wireless", "Wi-Fi"),
)

_FAMILY_GROUPS = (
    ("common", "md5 sha256 sha1 sha224 sha384 sha512 md4 sha512_224 sha512_256 ripemd160 sha3_256 sha3_512"),
    ("salted", "md5_pass_salt md5_salt_pass sha1_pass_salt sha1_salt_pass sha256_pass_salt sha256_salt_pass sha512_pass_salt sha512_salt_pass"),
    ("password_hashing", "bcrypt pbkdf2_sha1 pbkdf2_sha256 pbkdf2_sha512 scrypt argon2id"),
    ("windows", "ntlm lm netntlmv1 netntlmv2 krb5tgs krb5asrep"),
    ("linux", "sha512crypt md5crypt sha256crypt yescrypt"),
    ("web", "phpass django_pbkdf2_sha256 django_sha1 drupal7 joomla aspnet_identity_v3"),
    ("wireless", "wpa"),
)

ALGORITHM_FAMILIES: dict[str, str] = {
    name: family for family, names in _FAMILY_GROUPS for name in names.split()
}

# Verified hashcat mode numbers, quoted in the original numbering. Hashcat 8.x
# renumbered the KDF modes (Drupal 7 = 40020, Django PBKDF2 = 40022,
# PBKDF2-HMAC-SHA256 = 40024, PBKDF2-HMAC-SHA1 = 40032, PBKDF2-HMAC-SHA512 =
# 40034) but still accepts the original numbers below. ``None`` where hashcat
# has no equivalent mode. ASP.NET Identity V3 is PBKDF2-HMAC-SHA512, so it is
# cracked with mode 12100 after converting the AQ blob to
# ``sha512:<iterations>:<base64 salt>:<base64 subkey>``.
HASHCAT_MODES: dict[str, int | None] = {
    "md5": 0,
    "sha256": 1400,
    "ntlm": 1000,
    "sha1": 100,
    "sha224": 1300,
    "sha384": 10800,
    "sha512": 1700,
    "md4": 900,
    "lm": 3000,
    "md5_pass_salt": 10,
    "md5_salt_pass": 20,
    "sha1_pass_salt": 110,
    "sha1_salt_pass": 120,
    "sha256_pass_salt": 1410,
    "sha256_salt_pass": 1420,
    "sha512_pass_salt": 1710,
    "sha512_salt_pass": 1720,
    "sha512_224": None,
    "sha512_256": None,
    "ripemd160": 600,
    "bcrypt": 3200,
    "sha512crypt": 1800,
    "phpass": 400,
    "sha3_256": 17400,
    "sha3_512": 17600,
    "md5crypt": 500,
    "sha256crypt": 7400,
    "yescrypt": 36100,
    "pbkdf2_sha1": 12000,
    "pbkdf2_sha256": 10900,
    "pbkdf2_sha512": 12100,
    "django_pbkdf2_sha256": 10000,
    "django_sha1": 124,
    "drupal7": 7900,
    "joomla": 11,
    "aspnet_identity_v3": 12100,
    "scrypt": 8900,
    "argon2id": 34000,
    "netntlmv1": 5500,
    "netntlmv2": 5600,
    "krb5tgs": 13100,
    "krb5asrep": 18200,
    "wpa": 22000,
}

# Operator-facing input hints, in registry order.
_HEX_HINTS = {
    "md5": "32 hexadecimal characters",
    "sha256": "64 hexadecimal characters",
    "ntlm": "32 hexadecimal characters",
    "sha1": "40 hexadecimal characters",
    "sha224": "56 hexadecimal characters",
    "sha384": "96 hexadecimal characters",
    "sha512": "128 hexadecimal characters",
    "md4": "32 hexadecimal characters",
    "lm": "16 or 32 hexadecimal characters",
    "md5_pass_salt": "32 hexadecimal characters + salt",
    "md5_salt_pass": "32 hexadecimal characters + salt",
    "sha1_pass_salt": "40 hexadecimal characters + salt",
    "sha1_salt_pass": "40 hexadecimal characters + salt",
    "sha256_pass_salt": "64 hexadecimal characters + salt",
    "sha256_salt_pass": "64 hexadecimal characters + salt",
    "sha512_pass_salt": "128 hexadecimal characters + salt",
    "sha512_salt_pass": "128 hexadecimal characters + salt",
    "sha512_224": "56 hexadecimal characters",
    "sha512_256": "64 hexadecimal characters",
    "ripemd160": "40 hexadecimal characters",
    "sha3_256": "64 hexadecimal characters",
    "sha3_512": "128 hexadecimal characters",
}

_STORED_HINTS = {
    "bcrypt": "$2… full stored hash",
    "sha512crypt": "$6$… full stored hash",
    "phpass": "$P$… full stored hash",
    "md5crypt": "$1$<salt>$<digest>",
    "sha256crypt": "$5$[rounds=N$]<salt>$<digest>",
    "yescrypt": "$y$<params>$<salt>$<digest>",
    "pbkdf2_sha1": "sha1:<iterations>:<base64 salt>:<base64 digest>",
    "pbkdf2_sha256": "sha256:<iterations>:<base64 salt>:<base64 digest>",
    "pbkdf2_sha512": "sha512:<iterations>:<base64 salt>:<base64 digest>",
    "django_pbkdf2_sha256": "pbkdf2_sha256$<iterations>$<salt>$<base64 digest>",
    "django_sha1": "sha1$<salt>$<hex digest>",
    "drupal7": "$S$<rounds><salt><hash>",
    "joomla": "<md5 hex>:<salt>",
    "aspnet_identity_v3": "base64 string starting with AQ",
    "scrypt": "SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>",
    "argon2id": "$argon2id$v=19$m=…,t=…,p=…$<salt>$<tag>",
    "netntlmv1": "user::domain:<client challenge>:<response>:<challenge>",
    "netntlmv2": "user::domain:<challenge>:<digest>:<blob>",
    "krb5tgs": "$krb5tgs$23$*user$realm$spn*$checksum$edata2",
    "krb5asrep": "$krb5asrep$23$user@realm:checksum$edata2",
    "wpa": "WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*…]",
}

ALGORITHM_SYNTAX: dict[str, str] = {
    name: (_HEX_HINTS | _STORED_HINTS)[name] for name in ALGORITHM_NAMES
}

# Self-contained formats recognized by their leading literal, in the order
# the prefixes are tried (contracts/formats.md §3 Step 2).
PREFIX_SIGNATURES = (
    ("$argon2id$", "argon2id"),
    ("$y$", "yescrypt"),
    ("$krb5tgs$", "krb5tgs"),
    ("$krb5asrep$", "krb5asrep"),
    ("WPA*", "wpa"),
    ("SCRYPT:", "scrypt"),
    ("pbkdf2_sha256$", "django_pbkdf2_sha256"),
    ("$S$", "drupal7"),
    ("$2", "bcrypt"),
    ("$6$", "sha512crypt"),
    ("$P$", "phpass"),
    ("$1$", "md5crypt"),
    ("$5$", "sha256crypt"),
)

_ARGON2_ONLY = "Only the Argon2id variant ($argon2id$) is supported."
_GOST_YESCRYPT = "gost-yescrypt ($gy$) is not supported."
_KERBEROS_ETYPE = "Kerberos etype {etype} is not supported; only etype 23 is."
_KERBEROS_KIND = "Only Kerberos 5 TGS-REP and AS-REP tickets (etype 23) are supported."
_KERBEROS_PREFIXES = ("$krb5tgs$", "$krb5asrep$")


class HashInputError(ValueError):
    """Raised when a submitted hash value is malformed or unsupported."""


def _neighbour_error(trimmed: str) -> None:
    """Refuse neighbouring notations the tool cannot audit (§3 Step 1)."""
    if trimmed.startswith("$argon2") and not trimmed.startswith("$argon2id$"):
        raise HashInputError(_ARGON2_ONLY)
    if trimmed.startswith("$gy$"):
        raise HashInputError(_GOST_YESCRYPT)
    if trimmed.startswith("$krb5"):
        fields = trimmed.split("$")
        kind = f"${fields[1]}$" if len(fields) > 2 else ""
        etype = fields[2]
        if kind not in _KERBEROS_PREFIXES:
            raise HashInputError(_KERBEROS_KIND)
        if etype.isascii() and etype.isdigit() and etype != "23":
            raise HashInputError(_KERBEROS_ETYPE.format(etype=etype))


def check_hash_neighbour(value: str) -> None:
    """Reject unsupported neighboring hash formats before line resolution."""
    _neighbour_error(value.strip())


@dataclass
class HashAssessment:
    """Result of inspecting a submitted hash value's structure."""

    submitted: str
    normalized: str
    compatible_algorithms: tuple[str, ...] = ()
    ambiguous: bool = False
    error: str | None = None
    # Non-hex characters found in the value, used for error messages.
    invalid_characters: tuple[str, ...] = field(default_factory=tuple)
    # True when the value was recognized as a stored hash string rather than
    # a bare digest; ``normalized`` then holds that string exactly as stored.
    signature: bool = False


def normalize_hash(value: str) -> str:
    """Trim outer whitespace and lowercase the submitted hash string.

    Raises :class:`HashInputError` for empty or non-hex values.
    """
    if not isinstance(value, str):
        raise HashInputError("The hash value must be a string.")
    trimmed = value.strip()
    if not trimmed:
        raise HashInputError(
            "The hash value is empty. Provide a hexadecimal digest such as "
            "a 32-character (MD5/NTLM/MD4/LM) or 64-character (SHA-256) value."
        )
    invalid = tuple(sorted({ch for ch in trimmed if ch not in "0123456789abcdefABCDEF"}))
    if invalid:
        shown = ", ".join(repr(ch) for ch in invalid[:8])
        raise HashInputError(
            "The hash value contains characters that are not hexadecimal "
            f"({shown}). Supported formats use 0-9 and a-f only."
        )
    return trimmed.lower()


def _signature_assessment(value: str, algorithm: str) -> HashAssessment:
    return HashAssessment(
        submitted=value,
        normalized=value.strip(),
        compatible_algorithms=(algorithm,),
        ambiguous=False,
        signature=True,
    )


def format_error_message(error: FormatError) -> str:
    """Wrap a strict parser's reason in the operator-facing message."""
    return (
        f"The hash value is not a valid {ALGORITHM_LABELS[error.algorithm]} "
        f"hash: {error.reason}."
    )


def assess_hash(value: str) -> HashAssessment:
    """Inspect a submitted hash and report compatible supported algorithms.

    The assessment never claims that a shape uniquely proves an algorithm.
    A 32-hex value is always reported as ambiguous between MD5, NTLM, MD4,
    and the full 32-hex LM digest. Stored hash strings are recognized by
    their leading literal (bcrypt, yescrypt, Kerberos, ...) or by a strict
    structure detector (PBKDF2, NetNTLM, Joomla, ...); the full string is the
    target. Neighbouring notations the tool cannot audit are refused with an
    explicit message before anything else is tried.
    """
    if isinstance(value, str):
        trimmed = value.strip()
        check_hash_neighbour(trimmed)
        for prefix, signature_name in PREFIX_SIGNATURES:
            if trimmed.startswith(prefix):
                return _signature_assessment(value, signature_name)
        try:
            detected = detect_structured(trimmed)
        except FormatError as exc:
            raise HashInputError(format_error_message(exc)) from exc
        if detected is not None:
            return _signature_assessment(value, detected)
    normalized = normalize_hash(value)
    length = len(normalized)
    candidates = ALGORITHMS_BY_LENGTH.get(length, ())
    if not candidates:
        expected = ", ".join(str(n) for n in sorted(ALGORITHMS_BY_LENGTH))
        raise HashInputError(
            f"Unsupported hash shape: {length} hexadecimal characters. "
            f"Supported formats are {expected} characters long "
            "(LM: 16 or 32, MD5/NTLM/MD4: 32, SHA-1: 40, SHA-224: 56, "
            "SHA-256: 64, SHA-384: 96, SHA-512: 128)."
        )
    return HashAssessment(
        submitted=value,
        normalized=normalized,
        compatible_algorithms=candidates,
        ambiguous=len(candidates) > 1,
    )


def _validate_structured(value: str, algorithm: str) -> HashAssessment:
    """Strictly parse ``value`` as a self-contained format.

    The value is parsed whatever it looks like; a parse failure is an
    error and nothing is audited.
    """
    if not isinstance(value, str):
        raise HashInputError("The hash value must be a string.")
    try:
        parse_target(algorithm, value.strip())
    except FormatError as exc:
        raise HashInputError(format_error_message(exc)) from exc
    return _signature_assessment(value, algorithm)


def select_algorithm(value: str, algorithm: str | None) -> tuple[HashAssessment, str]:
    """Validate a submitted hash against an explicitly selected algorithm.

    ``algorithm`` must name one supported format. When the hash shape matches
    more than one supported format (the 32-hex MD5/NTLM overlap), an explicit
    selection is required — passing ``None`` raises :class:`HashInputError`
    instead of guessing. A self-contained format (Phase 12) is parsed
    strictly before it is returned, whether it was selected explicitly or
    recognized in the value.
    """
    if isinstance(algorithm, str) and algorithm.strip().lower() in STRUCTURED_FORMATS:
        structured = algorithm.strip().lower()
        return _validate_structured(value, structured), structured
    assessment = assess_hash(value)
    if algorithm is None:
        if assessment.ambiguous:
            names = " or ".join(assessment.compatible_algorithms)
            raise HashInputError(
                "This hash shape matches more than one supported format "
                f"({', '.join(assessment.compatible_algorithms)}). "
                f"Select an algorithm explicitly (--algorithm {names}) before auditing."
            )
        algorithm = assessment.compatible_algorithms[0]
    algorithm = algorithm.strip().lower()
    if algorithm not in ALGORITHM_NAMES:
        supported = ", ".join(ALGORITHM_NAMES)
        raise HashInputError(
            f"Unsupported algorithm {algorithm!r}. Supported formats: {supported}."
        )
    if algorithm in STRUCTURED_FORMATS:
        # Recognized by its prefix or by a detector; the stored string is
        # validated as strictly as an explicit selection.
        return _validate_structured(value, algorithm), algorithm
    if is_adaptive(algorithm):
        # The target is the full hash string; length checks do not apply.
        return assessment, algorithm
    accepted = accepted_lengths(algorithm)
    if len(assessment.normalized) not in accepted:
        shown = " or ".join(str(length) for length in accepted)
        raise HashInputError(
            f"The hash does not match the {algorithm} format: expected "
            f"{shown} hexadecimal characters, got {len(assessment.normalized)}."
        )
    # Salted formats share their base digest's shape but are opt-in explicit
    # selections, so the shape-compatibility check does not apply to them.
    if algorithm not in assessment.compatible_algorithms and not is_salted(algorithm):
        raise HashInputError(
            f"The hash shape is not compatible with {algorithm}. Compatible "
            f"formats for this shape: {', '.join(assessment.compatible_algorithms)}."
        )
    return assessment, algorithm
