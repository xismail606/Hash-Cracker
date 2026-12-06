"""Generate ``tests/fixtures/hash_format_vectors.json`` for Phase 12.

Run from the repository root with the project interpreter::

    .venv/Scripts/python.exe tests/tools/generate_hash_format_vectors.py

The file is the single vector set both backends are tested against
(``tests/test_structured.py`` and ``rust/crates/hc-core/tests/vectors.rs``),
so regenerate it whenever a vector changes and never edit it by hand.

What goes in:

* the published hashcat example of every format that has one (password
  ``hashcat``; ``hashcat!`` for the WPA capture);
* extra examples with small cost parameters, built here with ``hashlib`` and
  Passlib so the suites stay fast (the two in-package ports build their own);
* passwords that must not verify;
* malformed strings paired with the exact rejection message the contract
  (``specs/004-hash-format-expansion/contracts/formats.md``) requires. The
  messages are written out here from the contract, not read back from the
  implementation, and the generator fails if the implementation disagrees;
* ``identification`` blocks (pasted value -> compatible formats or error,
  auto-selection, and explicit selection), the catalog dumped from the Python
  registry, and a hashlist scenario.

The hashcat wiki's AS-REP example is truncated by seven bytes and cannot be
verified by any implementation; the ``krb5asrep`` example here is the
completed line (see research.md D14).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

import passlib.hash
from passlib.crypto import des as passlib_des

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from hash_cracker.algorithms import (  # noqa: E402
    ALGORITHM_FAMILIES,
    ALGORITHM_LABELS,
    ALGORITHM_NAMES,
    ALGORITHM_SYNTAX,
    FAMILIES,
    HASHCAT_MODES,
    PREFIX_SIGNATURES,
    HashInputError,
    assess_hash,
    format_error_message,
    is_adaptive,
    is_salted,
    select_algorithm,
)
from hash_cracker.argon2 import argon2id_hash  # noqa: E402
from hash_cracker.hashing import verify_candidate  # noqa: E402
from hash_cracker.structured import FormatError, parse_target  # noqa: E402
from hash_cracker.yescrypt import yescrypt_hash  # noqa: E402

PASSWORD = "hashcat"
SECOND = "Phase12-Secret"
THIRD = "letmein!"
CANDIDATE_REJECTS = ["hashcat", "password", "Password", "123456", "", "hashcat ", "hashca", "hashcat!"]
LIMITS = {
    "max_kdf_memory_bytes": 1_073_741_824,
    "max_iterations": 10_000_000,
    "max_argon2_memory_kib": 1_048_576,
    "max_drupal_log2_rounds": 30,
    "max_kerberos_edata2_hex": 16_384,
    "max_netntlmv2_blob_hex": 2_048,
    "max_wpa_eapol_bytes": 256,
}


# --- independent builders (hashlib / Passlib only) ------------------------


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def rc4(key: bytes, data: bytes) -> bytes:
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


def nt_hash(password: str) -> bytes:
    return bytes.fromhex(passlib.hash.nthash.hash(password))


_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def drupal_itoa64(data: bytes) -> str:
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


def drupal7(password: str, log2_rounds: int, salt: str) -> str:
    digest = hashlib.sha512(salt.encode() + password.encode()).digest()
    for _ in range(1 << log2_rounds):
        digest = hashlib.sha512(digest + password.encode()).digest()
    return f"$S${_ITOA64[log2_rounds]}{salt}{drupal_itoa64(digest)[:43]}"


def pbkdf2_line(prf: str, iterations: int, salt: bytes, password: str, length: int) -> str:
    digest = hashlib.pbkdf2_hmac(prf, password.encode(), salt, iterations, dklen=length)
    return f"{prf}:{iterations}:{b64(salt)}:{b64(digest)}"


def django_pbkdf2(iterations: int, salt: str, password: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations, dklen=32)
    return f"pbkdf2_sha256${iterations}${salt}${b64(digest)}"


def django_sha1(salt: str, password: str) -> str:
    return f"sha1${salt}${hashlib.sha1(salt.encode() + password.encode()).hexdigest()}"


def joomla(salt: str, password: str) -> str:
    return f"{hashlib.md5(password.encode() + salt.encode()).hexdigest()}:{salt}"


def aspnet_raw(marker: int, prf_id: int, iterations: int, declared_salt_length: int, salt: bytes, subkey: bytes) -> str:
    blob = bytes([marker]) + struct.pack(">III", prf_id, iterations, declared_salt_length) + salt + subkey
    return b64(blob)


def aspnet(prf_id: int, iterations: int, salt: bytes, password: str, subkey_length: int = 32) -> str:
    prf = {0: "sha1", 1: "sha256", 2: "sha512"}[prf_id]
    subkey = hashlib.pbkdf2_hmac(prf, password.encode(), salt, iterations, dklen=subkey_length)
    return aspnet_raw(0x01, prf_id, iterations, len(salt), salt, subkey)


def scrypt_line(n: int, r: int, p: int, salt: bytes, password: str, length: int = 32) -> str:
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=length, maxmem=2**30)
    return f"SCRYPT:{n}:{r}:{p}:{b64(salt)}:{b64(digest)}"


def netntlmv1(user: str, domain: str, client: bytes | None, server: bytes, password: str) -> str:
    """``client`` is None for the classic layout, else the 8-byte ESS client challenge."""
    if client is None:
        client_hex, challenge = "", server
    else:
        client_hex, challenge = client.hex() + "0" * 32, hashlib.md5(server + client).digest()[:8]
    keys = nt_hash(password) + b"\x00" * 5
    response = b"".join(passlib_des.des_encrypt_block(keys[i : i + 7], challenge) for i in (0, 7, 14))
    return f"{user}::{domain}:{client_hex}:{response.hex()}:{server.hex()}"


def netntlmv2(user: str, domain: str, server: bytes, blob: bytes, password: str) -> str:
    identity = (user.encode().upper() + domain.encode()).decode("latin-1").encode("utf-16-le")
    key = hmac_md5(nt_hash(password), identity)
    return f"{user}::{domain}:{server.hex()}:{hmac_md5(key, server + blob).hex()}:{blob.hex()}"


def kerberos(usage: bytes, password: str, plaintext: bytes) -> tuple[str, str]:
    """Return (checksum, edata2) of an RC4-HMAC (etype 23) enc-part."""
    k1 = hmac_md5(nt_hash(password), usage)
    checksum = hmac_md5(k1, plaintext)
    return checksum.hex(), rc4(hmac_md5(k1, checksum), plaintext).hex()


MAC_AP, MAC_STA, ESSID = bytes.fromhex("fc690c158264"), bytes.fromhex("f4747f87f9f4"), b"hashcat-essid"
ANONCE, SNONCE = bytes(range(32)), bytes(range(32, 64))


def eapol_frame(key_version: int, snonce: bytes = SNONCE) -> bytes:
    body = b"\xfe" if key_version == 1 else b"\x01"
    body += struct.pack(">H", (1 << 8) | (1 << 3) | key_version)
    body += struct.pack(">H", 32 if key_version == 1 else 0)
    body += struct.pack(">Q", 1) + snonce + b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8 + b"\x00" * 16
    wpa_ie = bytes.fromhex("dd160050f20101000050f20201000050f20201000050f202")
    rsn_ie = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
    key_data = wpa_ie if key_version == 1 else rsn_ie
    return b"\x01\x03" + struct.pack(">H", len(body)) + body + struct.pack(">H", len(key_data)) + key_data


def pmk(password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password.encode(), ESSID, 4096, 32)


def wpa_pmkid(password: str, sha256: bool) -> str:
    pmkid = hmac.new(pmk(password), b"PMK Name" + MAC_AP + MAC_STA, hashlib.sha256 if sha256 else hashlib.sha1).digest()
    return pmkid_line(pmkid[:16].hex(), "02" if sha256 else "")


def pmkid_line(mic_hex: str, message_pair: str = "", **field: str) -> str:
    parts = {
        "type": "01",
        "ap": MAC_AP.hex(),
        "station": MAC_STA.hex(),
        "essid": ESSID.hex(),
    } | field
    return f"WPA*{parts['type']}*{mic_hex}*{parts['ap']}*{parts['station']}*{parts['essid']}***{message_pair}"


def wpa_eapol(password: str, key_version: int, message_pair: str) -> str:
    frame = eapol_frame(key_version)
    ptk = hmac.new(
        pmk(password), b"Pairwise key expansion\x00" + MAC_STA + MAC_AP + ANONCE + SNONCE + b"\x00", hashlib.sha1
    ).digest()[:16]
    mic = hmac.new(ptk, frame, hashlib.md5 if key_version == 1 else hashlib.sha1).digest()[:16]
    return eapol_line(mic.hex(), ANONCE.hex(), frame.hex(), message_pair)


def eapol_line(mic_hex: str, anonce_hex: str, frame_hex: str, message_pair: str = "00", kind: str = "02") -> str:
    return f"WPA*{kind}*{mic_hex}*{MAC_AP.hex()}*{MAC_STA.hex()}*{ESSID.hex()}*{anonce_hex}*{frame_hex}*{message_pair}"


def with_key_version(frame_hex: str, key_version: int) -> str:
    frame = bytearray(bytes.fromhex(frame_hex))
    frame[5:7] = struct.pack(">H", struct.unpack(">H", frame[5:7])[0] & ~3 | key_version)
    return bytes(frame).hex()


# --- published hashcat examples (hashcat wiki, example-hashes page) -------

OFFICIAL = {
    "sha3_256": "d60fcf6585da4e17224f58858970f0ed5ab042c3916b76b0b828e62eaf636cbd",
    "sha3_512": (
        "7c2dc1d743735d4e069f3bda85b1b7e9172033dfdd8cd599ca094ef8570f3930"
        "c3f2c0b7afc8d6152ce4eaad6057a2ff22e71934b3a3dd0fb55a7fc84a53144e"
    ),
    "md5crypt": "$1$38652870$DUjsu4TTlTsOe/xxZ05uf/",
    "sha256crypt": "$5$7777657035274252$XftMj84MW.New1/ViLY5V4CM4Y7EBvfETaZsCW9vcJ8",
    "yescrypt": "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD",
    "pbkdf2_sha1": "sha1:1000:MTYwNTM4MDU4Mzc4MzA=:aGghFQBtQ8+WVlMk5GEaMw==",
    "pbkdf2_sha256": "sha256:1000:NjI3MDM3:vVfavLQL9ZWjg8BUMq6/FB8FtpkIGWYk",
    "pbkdf2_sha512": "sha512:1000:NzY2:DNWohLbdIWIt4Npk9gpTvA==",
    "django_pbkdf2_sha256": "pbkdf2_sha256$10000$1135411628$bFYX62rfJobJ07VwrUMXfuffLfj2RDM2G6/BrTrUWkE=",
    "django_sha1": "sha1$fe76b$02d5916550edf7fc8c886f044887f4b1abf9b013",
    "drupal7": "$S$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQRh",
    "joomla": "b78f863f2c67410c41e617f724e22f34:89384528665349271307465505333378",
    "scrypt": "SCRYPT:16384:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=",
    "argon2id": "$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU",
    "netntlmv1": (
        "::5V4T:ada06359242920a500000000000000000000000000000000"
        ":0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea:9c23f6c094853920"
    ),
    "netntlmv2": (
        "0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08"
        ":010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700"
    ),
    "krb5tgs": (
        "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc"
        "$35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350d879ae189a8cb769e"
        "01fa573c6315232b37e4bcad9105520640a781e5fd85c09615e78267e494f433f067cc6958200a82f706"
        "27ce0eebc2ac445729c2a8a0255dc3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affa"
        "a3ae97f5cd866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2440edd96c"
        "82479645ccdb06bae0eead3b7f639178a90cf24d9a"
    ),
    "wpa": "WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d6573736964***",
}
OFFICIAL_PASSWORD = {name: PASSWORD for name in OFFICIAL} | {"wpa": "hashcat!"}

# The wiki's AS-REP line is seven bytes short (research.md D14). This is its
# checksum and the 226 bytes it does carry; the generator completes the
# cleartext with the published ticket and re-encrypts under the same stream.
ASREP_CHECKSUM = "3e156ada591263b8aab0965f5aebd837"
ASREP_PUBLISHED = (
    "007497cb51b6c8116d6407a782ea0e1c5402b17db7afa6b05a6d30ed164a9933c754d720e279c6c57367"
    "9bd27128fe77e5fea1f72334c1193c8ff0b370fadc6368bf2d49bbfdba4c5dccab95e8c8ebfdc75f438a0"
    "797dbfb2f8a1a5f4c423f9bfc1fea483342a11bd56a216f4d5158ccc4b224b52894fadfba3957dfe4b6b"
    "8f5f9f9fe422811a314768673e0c924340b8ccb84775ce9defaa3baa0910b676ad0036d13032b0dd94e3b"
    "13903cc738a7b6d00b0b3c210d1f972a6c7cae9bd3c959acf7565be528fc179118f28c679f6deeee1456f"
    "0781eb8154e18e49cb27b64bf74cd"
)
# The cleartext enc-parts, as RC4-HMAC decrypts them: an 8-byte confounder
# followed by the DER encoding of the published tickets.
# Cleartext enc-parts, as RC4-HMAC decrypts them: an 8-byte confounder then the DER
# encoding of the published tickets (hashcat's tools/test_modules/m13100.py,
# CLEARTEXT_TICKET, and m18200.py, CLEARTEXT_TICKET).
TGS_TICKET = bytes.fromhex(
    "6381b03081ada00703050050a00000a11b3019a003020117a112041058e0d77776e8b8e03991f2966939222a"
    "a2171b154d594b5242544553542e434f4e544f534f2e434f4da3133011a003020102a10a30081b067472616e"
    "6365a40b3009a003020101a1020400a511180f32303136303231353134343735305aa611180f323031363032"
    "31353134343735305aa711180f32303136303231363030343735305aa811180f323031363032323231343437"
    "35305a"
)
ASREP_TICKET = bytes.fromhex(
    "7981df3081dca01b3019a003020117a112041071e026814da23f129f0e67a01b73f79aa11c301a3018a00302"
    "0100a111180f32303138313033303039353831365aa206020460fdc6caa311180f3230333730393134303234"
    "3830355aa40703050050c10000a511180f32303138313033303039353831365aa611180f3230313831303330"
    "3039353831365aa711180f32303138313033303139353831365aa811180f3230313831303331313030343338"
    "5aa90d1b0b545952454c4c2e434f5250aa20301ea003020101a11730151b066b72627467741b0b545952454c"
    "4c2e434f5250"
)

LEGACY_ADAPTIVE = {
    "bcrypt": "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou",
    "sha512crypt": "$6$72820166$U4DVzpcYxgw7MVVDGGvB2/H5lRistD5.Ah4upwENR5UtffLR4X4SxSzfREv8z6wVl0jRFX40/KnYVvK4829kD1",
    "phpass": "$P$946647711V1klyitUYhtB8Yw5DMA/w.",
}


def refuse(name: str, reason: str) -> dict[str, str]:
    return {"reason": reason, "message": format_error_message(FormatError(name, reason))}


def complete_asrep() -> str:
    k1 = hmac_md5(nt_hash(PASSWORD), b"\x08\x00\x00\x00")
    k3 = hmac_md5(k1, bytes.fromhex(ASREP_CHECKSUM))
    published_plain = rc4(k3, bytes.fromhex(ASREP_PUBLISHED))
    if published_plain[8:] != ASREP_TICKET[: len(published_plain) - 8]:
        raise SystemExit("AS-REP reconstruction failed: the published prefix does not match the ticket")
    full_plain = published_plain[:8] + ASREP_TICKET
    if hmac_md5(k1, full_plain).hex() != ASREP_CHECKSUM:
        raise SystemExit("AS-REP reconstruction failed: the checksum does not cover the completed ticket")
    return f"$krb5asrep$23$user@domain.com:{ASREP_CHECKSUM}${rc4(k3, full_plain).hex()}"


def build_formats() -> dict[str, dict]:
    formats: dict[str, dict] = {}

    def add(name: str, examples: list[tuple[str, str]], invalid: list[dict[str, str]], **extra: object) -> None:
        passwords = {password for _, password in examples}
        formats[name] = {
            "examples": [{"hash": value, "password": password} for value, password in examples],
            "rejects": [p for p in CANDIDATE_REJECTS if p not in passwords],
            "invalid": [{"value": value, **refuse(name, reason)} for value, reason in invalid],
            **extra,
        }

    # --- fast formats ------------------------------------------------------
    add("sha3_256", [(OFFICIAL["sha3_256"], PASSWORD), (hashlib.sha3_256(SECOND.encode()).hexdigest(), SECOND)], [])
    add("sha3_512", [(OFFICIAL["sha3_512"], PASSWORD), (hashlib.sha3_512(SECOND.encode()).hexdigest(), SECOND)], [])

    # --- crypt(3) ----------------------------------------------------------
    md5_shape = "expected $1$<salt of 1-8 characters>$<22-character digest>"
    add(
        "md5crypt",
        [
            (OFFICIAL["md5crypt"], PASSWORD),
            (passlib.hash.md5_crypt.hash(SECOND, salt="abcdefgh"), SECOND),
            (passlib.hash.md5_crypt.hash(THIRD, salt="x"), THIRD),
        ],
        [
            ("$1$38652870$DUjsu4TTlTsOe/xxZ05uf", md5_shape),
            ("$1$0123456789$DUjsu4TTlTsOe/xxZ05uf/", md5_shape),
            ("$1$$DUjsu4TTlTsOe/xxZ05uf/", md5_shape),
            ("$1$38652870$DUjsu4TTlTsOe/xxZ05uf!", md5_shape),
            ("", md5_shape),
        ],
    )
    sha256_shape = "expected $5$[rounds=N$]<salt of up to 16 characters>$<43-character digest>"
    add(
        "sha256crypt",
        [
            (OFFICIAL["sha256crypt"], PASSWORD),
            (passlib.hash.sha256_crypt.hash(SECOND, salt="saltsalt", rounds=1000), SECOND),
            (passlib.hash.sha256_crypt.hash(THIRD, salt="", rounds=1000), THIRD),
        ],
        [
            ("$5$7777657035274252$XftMj84MW.New1/ViLY5V4CM4Y7EBvfETaZsCW9vcJ", sha256_shape),
            ("$5$rounds=abc$saltsalt$XftMj84MW.New1/ViLY5V4CM4Y7EBvfETaZsCW9vcJ8", sha256_shape),
            ("$5$012345678901234567$salt$XftMj84MW.New1/ViLY5V4CM4Y7EBvfETaZsCW9vcJ8", sha256_shape),
            (LEGACY_ADAPTIVE["sha512crypt"], sha256_shape),
            ("", sha256_shape),
        ],
    )

    # --- PBKDF2 ------------------------------------------------------------
    salt, long_salt = b"phase12 salt", bytes(range(65))
    for name, prf, length in (("pbkdf2_sha1", "sha1", 20), ("pbkdf2_sha256", "sha256", 20), ("pbkdf2_sha512", "sha512", 64)):
        shape = f"expected the shape {prf}:<iterations>:<base64 salt>:<base64 digest>"
        good_salt, good_digest = b64(salt), b64(hashlib.pbkdf2_hmac(prf, PASSWORD.encode(), salt, 1000, dklen=length))
        other = "sha512" if prf != "sha512" else "sha1"
        add(
            name,
            [
                (OFFICIAL[name], PASSWORD),
                (pbkdf2_line(prf, 1000, salt, SECOND, length), SECOND),
                (pbkdf2_line(prf, 1, b"s", THIRD, 4), THIRD),
            ],
            [
                (f"{prf}:1000:{good_salt}", shape),
                (f"{prf}:1000:{good_digest}", shape),
                (f"{prf}:1000:{good_salt}:{good_digest}:extra", shape),
                (f"{other}:1000:{good_salt}:{good_digest}", shape),
                (f"{prf}:1e3:{good_salt}:{good_digest}", shape),
                (f"{prf}:0:{good_salt}:{good_digest}", "the iteration count must be between 1 and 10000000"),
                (f"{prf}:10000001:{good_salt}:{good_digest}", "the iteration count must be between 1 and 10000000"),
                (f"{prf}:1000::{good_digest}", "the salt must be 1-64 bytes"),
                (f"{prf}:1000:{b64(long_salt)}:{good_digest}", "the salt must be 1-64 bytes"),
                (f"{prf}:1000:{good_salt}:", "the digest must be 1-64 bytes"),
                (pbkdf2_line(prf, 1000, salt, PASSWORD, 65), "the digest must be 1-64 bytes"),
                (f"{prf}:1000:{good_salt[:-1]}:{good_digest}", "the salt or digest is not valid base64"),
                (f"{prf}:1000:{good_salt}:%%%$", "the salt or digest is not valid base64"),
                ("", shape),
            ],
        )

    # --- Django, Drupal, Joomla, ASP.NET -----------------------------------
    django_digest = b64(hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), b"1135411628", 10000, dklen=32))
    add(
        "django_pbkdf2_sha256",
        [
            (OFFICIAL["django_pbkdf2_sha256"], PASSWORD),
            (django_pbkdf2(100, "phase12", SECOND), SECOND),
            (django_pbkdf2(100000, "x" * 64, THIRD), THIRD),
        ],
        [
            ("pbkdf2_sha256$10000$1135411628", "expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>"),
            ("pbkdf2_sha256$10000$1135411628$" + django_digest + "$extra", "expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>"),
            ("pbkdf2_sha1$10000$1135411628$" + django_digest, "expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>"),
            ("pbkdf2_sha256$0$1135411628$" + django_digest, "the iteration count must be between 1 and 10000000"),
            ("pbkdf2_sha256$10000001$1135411628$" + django_digest, "the iteration count must be between 1 and 10000000"),
            ("pbkdf2_sha256$10000$$" + django_digest, "the salt must be 1-64 characters"),
            ("pbkdf2_sha256$10000$1135411628:x$" + django_digest, "the salt must be 1-64 characters"),
            ("pbkdf2_sha256$10000$" + "x" * 65 + "$" + django_digest, "the salt must be 1-64 characters"),
            ("pbkdf2_sha256$10000$1135411628$" + django_digest[:-1], "the digest is not valid base64"),
            ("pbkdf2_sha256$10000$1135411628$" + b64(bytes(31)), "the digest must be 32 bytes"),
            ("pbkdf2_sha256$10000$1135411628$" + b64(bytes(33)), "the digest must be 32 bytes"),
        ],
    )
    django_sha1_digest = hashlib.sha1(b"fe76b" + PASSWORD.encode()).hexdigest()
    add(
        "django_sha1",
        [
            (OFFICIAL["django_sha1"], PASSWORD),
            (django_sha1("phase12", SECOND), SECOND),
            (django_sha1("x" * 64, THIRD), THIRD),
        ],
        [
            ("sha1$fe76b", "expected the shape sha1$<salt>$<40 hexadecimal characters>"),
            ("sha1$fe76b$" + django_sha1_digest + "$extra", "expected the shape sha1$<salt>$<40 hexadecimal characters>"),
            ("sha1$$" + django_sha1_digest, "the salt must be 1-64 characters"),
            ("sha1$fe76b:x$" + django_sha1_digest, "the salt must be 1-64 characters"),
            ("sha1$" + "x" * 65 + "$" + django_sha1_digest, "the salt must be 1-64 characters"),
            ("sha1$fe76b$" + django_sha1_digest[:-1], "the digest must be 40 hexadecimal characters"),
            ("sha1$fe76b$" + "z" * 40, "the digest must be 40 hexadecimal characters"),
            ("", "expected the shape sha1$<salt>$<40 hexadecimal characters>"),
        ],
    )
    drupal_shape = "expected the shape $S$<rounds><8-character salt><43-character hash>"
    add(
        "drupal7",
        [
            (OFFICIAL["drupal7"], PASSWORD),
            (drupal7(SECOND, 4, "drupal12"), SECOND),
            (drupal7(THIRD, 0, "12345678"), THIRD),
        ],
        [
            ("$S$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQR", drupal_shape),
            ("$S$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQR!", drupal_shape),
            ("$P$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQRh", drupal_shape),
            ("$S$~20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQRh", drupal_shape),
            ("$S$V20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQRh", "the iteration character must encode at most 2**30 rounds"),
            ("", drupal_shape),
        ],
    )
    joomla_shape = "expected the shape <32 hexadecimal characters>:<salt>"
    add(
        "joomla",
        [
            (OFFICIAL["joomla"], PASSWORD),
            (joomla("phase12", SECOND), SECOND),
            (joomla("x" * 64, THIRD), THIRD),
        ],
        [
            ("b78f863f2c67410c41e617f724e22f34", joomla_shape),
            ("b78f863f2c67410c41e617f724e22f3", joomla_shape),
            ("b78f863f2c67410c41e617f724e22f3z", joomla_shape),
            ("b78f863f2c67410c41e617f724e22f34:", "the salt must be 1-64 characters"),
            ("b78f863f2c67410c41e617f724e22f34:89384528665349271307465505333378:extra", "the salt must be 1-64 characters"),
            ("b78f863f2c67410c41e617f724e22f34:" + "x" * 65, "the salt must be 1-64 characters"),
        ],
    )
    aspnet_shape = "expected a base64 string starting with AQ (the 0x01 format marker)"
    sixteen = b"0123456789abcdef"
    add(
        "aspnet_identity_v3",
        [
            (aspnet(0, 1000, sixteen, PASSWORD), PASSWORD),
            (aspnet(1, 100, b"\x00" * 16, SECOND), SECOND),
            (aspnet(2, 100000, b"Y" * 24, THIRD, subkey_length=16), THIRD),
        ],
        [
            ("AgAAAAIAAYagAAAAE", aspnet_shape),
            ("", aspnet_shape),
            ("AQ!!!!!", "the payload is not valid base64"),
            (aspnet_raw(0x01, 3, 1000, 16, sixteen, bytes(32)), "the pseudo-random function must be 0 (HMAC-SHA1), 1 (HMAC-SHA256), or 2 (HMAC-SHA512)"),
            (aspnet_raw(0x01, 0, 0, 16, sixteen, bytes(32)), "the iteration count must be between 1 and 10000000"),
            (aspnet_raw(0x01, 0, 10000001, 16, sixteen, bytes(32)), "the iteration count must be between 1 and 10000000"),
            (aspnet_raw(0x01, 0, 1000, 15, sixteen, bytes(32)), "the salt must be at least 16 bytes"),
            (aspnet_raw(0x01, 0, 1000, 200, sixteen, bytes(32)), "the declared salt length does not fit the payload"),
            (aspnet_raw(0x01, 0, 1000, 16, sixteen, bytes(15)), "the subkey must be at least 16 bytes"),
        ],
    )

    # --- scrypt ------------------------------------------------------------
    scrypt_salt, scrypt_digest = b64(b"91275488"), b64(hashlib.scrypt(PASSWORD.encode(), salt=b"91275488", n=16384, r=8, p=1, dklen=32, maxmem=2**30))
    scrypt_shape = "expected the shape SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>"
    add(
        "scrypt",
        [
            (OFFICIAL["scrypt"], PASSWORD),
            (scrypt_line(16, 1, 1, b"salt", SECOND), SECOND),
            (scrypt_line(2, 1, 2, b"other salt", THIRD, length=16), THIRD),
        ],
        [
            ("SCRYPT:16384:8:1:OTEyNzU0ODg=", scrypt_shape),
            (f"SCRYPT:16384:8:1:{scrypt_salt}:{scrypt_digest}:extra", scrypt_shape),
            ("scrypt:16384:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", scrypt_shape),
            ("SCRYPT:x:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", scrypt_shape),
            ("SCRYPT:1.5:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", scrypt_shape),
            ("SCRYPT:1000:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", "N must be a power of two of at least 2"),
            ("SCRYPT:1:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", "N must be a power of two of at least 2"),
            ("SCRYPT:16384:0:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", "r and p must be at least 1"),
            ("SCRYPT:16384:8:0:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", "r and p must be at least 1"),
            (f"SCRYPT:16384:8:1::{scrypt_digest}", "the salt must be 1-64 bytes"),
            (f"SCRYPT:16384:8:1:{b64(bytes(65))}:{scrypt_digest}", "the salt must be 1-64 bytes"),
            (f"SCRYPT:16384:8:1:{scrypt_salt}:", "the digest must be 1-64 bytes"),
            (scrypt_line(16384, 8, 1, b"91275488", PASSWORD, length=65), "the digest must be 1-64 bytes"),
            ("SCRYPT:16384:8:1:OTEyNzU0ODg:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", "the salt or digest is not valid base64"),
            ("SCRYPT:16777216:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c=", "the parameters need 17179872256 bytes of memory, above the 1073741824-byte limit"),
        ],
    )

    # --- NetNTLM -----------------------------------------------------------
    server = bytes.fromhex("9c23f6c094853920")
    v1_response = "0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea"
    v1_shape = "expected the shape user::domain:<client challenge>:<48-hex response>:<16-hex challenge>"
    names_long = "the username must be at most 256 characters and the domain at most 256 characters"
    add(
        "netntlmv1",
        [
            (OFFICIAL["netntlmv1"], PASSWORD),
            (netntlmv1("admin", "CORP", None, server, SECOND), SECOND),
            (netntlmv1("_hashes", "Domain", bytes.fromhex("1122334455667788"), server, THIRD), THIRD),
            (netntlmv1("user", "", bytes(range(1, 9)), bytes(8), "hashcat!"), "hashcat!"),
        ],
        [
            (f"user:pwd:domain::{v1_response}:{server.hex()}", v1_shape),
            (f"user::domain::{v1_response}:{server.hex()}:extra", v1_shape),
            (f"user::domain::{v1_response}", v1_shape),
            ("u" * 257 + f"::domain::{v1_response}:{server.hex()}", names_long),
            ("user::" + "d" * 257 + f"::{v1_response}:{server.hex()}", names_long),
            (f"user::domain:ada06359242920a:{v1_response}:{server.hex()}", "the client challenge must be 0 or an even number of up to 48 hexadecimal characters"),
            (f"user::domain:zz:{v1_response}:{server.hex()}", "the client challenge must be 0 or an even number of up to 48 hexadecimal characters"),
            ("user::domain:" + "aa" * 25 + f":{v1_response}:{server.hex()}", "the client challenge must be 0 or an even number of up to 48 hexadecimal characters"),
            (f"user::domain::{v1_response[:-1]}:{server.hex()}", "the response must be 48 hexadecimal characters"),
            ("user::domain::" + "zz" * 24 + f":{server.hex()}", "the response must be 48 hexadecimal characters"),
            (f"user::domain::{v1_response}:{server.hex()[:-1]}", "the challenge must be 16 hexadecimal characters"),
            (f"user::domain::{v1_response}:zz", "the challenge must be 16 hexadecimal characters"),
            ("", v1_shape),
        ],
    )
    blob = bytes.fromhex("010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700")
    v2_digest = "aab8bf8675658dd2a939458a1077ba08"
    v2_blob = blob.hex()
    v2_shape = "expected the shape user::domain:<16-hex challenge>:<32-hex digest>:<hex blob>"
    add(
        "netntlmv2",
        [
            (OFFICIAL["netntlmv2"], PASSWORD),
            (netntlmv2("administrator", "corp.local", bytes(8), blob, SECOND), SECOND),
            (netntlmv2("", "", server, bytes.fromhex("ff00"), THIRD), THIRD),
        ],
        [
            (f"u:pwd:d:{server.hex()}:{v2_digest}:{v2_blob}", v2_shape),
            (f"u::d:{server.hex()}:{v2_digest}:{v2_blob}:extra", v2_shape),
            (f"u::d:zz:{v2_digest}:{v2_blob}", "the challenge must be 16 hexadecimal characters"),
            (f"u::d:{server.hex()[:-1]}:{v2_digest}:{v2_blob}", "the challenge must be 16 hexadecimal characters"),
            (f"u::d:{server.hex()}:{v2_digest[:-1]}:{v2_blob}", "the digest must be 32 hexadecimal characters"),
            ("u::d:" + server.hex() + ":" + "zz" * 16 + f":{v2_blob}", "the digest must be 32 hexadecimal characters"),
            (f"u::d:{server.hex()}:{v2_digest}:0", "the blob must be 2-2048 hexadecimal characters"),
            (f"u::d:{server.hex()}:{v2_digest}:zz", "the blob must be 2-2048 hexadecimal characters"),
            ("u::d:" + server.hex() + f":{v2_digest}:" + "aa" * 1025, "the blob must be 2-2048 hexadecimal characters"),
            ("u" * 257 + f"::d:{server.hex()}:{v2_digest}:{v2_blob}", names_long),
        ],
    )

    # --- Kerberos ----------------------------------------------------------
    tgs_checksum, tgs_edata2 = OFFICIAL["krb5tgs"].rsplit("$", 2)[1:]
    asrep = complete_asrep()
    asrep_checksum, asrep_edata2 = asrep.rsplit("$", 2)[1:]
    asrep_checksum = asrep_checksum.rsplit(":", 1)[1]
    tgs_second = kerberos(b"\x02\x00\x00\x00", SECOND, bytes(8) + TGS_TICKET)
    tgs_third = kerberos(b"\x02\x00\x00\x00", THIRD, b"\x01" * 8 + TGS_TICKET[:120])
    asrep_second = kerberos(b"\x08\x00\x00\x00", SECOND, bytes(8) + ASREP_TICKET)
    asrep_third = kerberos(b"\x08\x00\x00\x00", THIRD, b"\x02" * 8 + ASREP_TICKET[:128])
    checksum_rule = "the checksum must be 32 hexadecimal characters"
    edata2_rule = "edata2 must be 64-16384 hexadecimal characters"
    tgs_shape = (
        "expected one of the shapes $krb5tgs$23$*user$realm$spn*$checksum$edata2, "
        "$krb5tgs$23$user$realm$checksum$edata2, $krb5tgs$23$checksum$edata2, "
        "or $krb5tgs$spn:checksum$edata2"
    )
    asrep_shape = (
        "expected one of the shapes $krb5asrep$23$user@realm:checksum$edata2, "
        "$krb5asrep$user@realm:checksum$edata2, or $krb5asrep$23$user$realm$checksum$edata2"
    )
    add(
        "krb5tgs",
        [
            (OFFICIAL["krb5tgs"], PASSWORD),
            (f"$krb5tgs$23$user$realm${tgs_checksum}${tgs_edata2}", PASSWORD),
            (f"$krb5tgs$23${tgs_checksum}${tgs_edata2}", PASSWORD),
            (f"$krb5tgs$test/spn:{tgs_checksum}${tgs_edata2}", PASSWORD),
            (f"$krb5tgs$23$*service$DOMAIN$cifs/host*${tgs_second[0]}${tgs_second[1]}", SECOND),
            (f"$krb5tgs$23$svc$CORP${tgs_third[0]}${tgs_third[1]}", THIRD),
        ],
        [
            (f"$krb5tgs$23$*user$realm$test/spn*${tgs_checksum[:-2]}${tgs_edata2}", checksum_rule),
            (f"$krb5tgs$23$*user$realm$test/spn*${'z' * 32}${tgs_edata2}", checksum_rule),
            (f"$krb5tgs$23$*user$realm$test/spn*${tgs_checksum}${tgs_edata2[:62]}", edata2_rule),
            (f"$krb5tgs$23$*user$realm$test/spn*${tgs_checksum}${tgs_edata2[:-1]}", edata2_rule),
            (f"$krb5tgs$23$*user$realm$test/spn*${tgs_checksum}${'zz' * 32}", edata2_rule),
            (f"$krb5tgs$23$*user$realm$test/spn*${tgs_checksum}${'ab' * 8193}", edata2_rule),
            (f"$krb5tgs$23$user$realm${tgs_checksum}", tgs_shape),
            (f"$krb5tgs$23$user$realm$extra${tgs_checksum}${tgs_edata2}", tgs_shape),
            (f"$krb5tgs$23$*user$realm$spn${tgs_checksum}${tgs_edata2}", tgs_shape),
            (f"$krb5tgs$18$user$realm${tgs_checksum}${tgs_edata2}", tgs_shape),
            ("$krb5tgs$", tgs_shape),
        ],
    )
    add(
        "krb5asrep",
        [
            (asrep, PASSWORD),
            (f"$krb5asrep$user@domain.com:{asrep_checksum}${asrep_edata2}", PASSWORD),
            (f"$krb5asrep$23$user$domain.com${asrep_checksum}${asrep_edata2}", PASSWORD),
            (f"$krb5asrep$23$svc@CORP.LOCAL:{asrep_second[0]}${asrep_second[1]}", SECOND),
            (f"$krb5asrep$third@realm:{asrep_third[0]}${asrep_third[1]}", THIRD),
        ],
        [
            (f"$krb5asrep$23$user@domain.com:{asrep_checksum[:-2]}${asrep_edata2}", checksum_rule),
            (f"$krb5asrep$23$user@domain.com:{asrep_checksum}${asrep_edata2[:62]}", edata2_rule),
            (f"$krb5asrep$23$user@domain.com:{asrep_checksum}${asrep_edata2[:-1]}", edata2_rule),
            (f"$krb5asrep$23$user@domain.com:{asrep_checksum}${'z' * 64}", edata2_rule),
            (f"$krb5asrep$23$user@domain.com:{asrep_checksum}", asrep_shape),
            (f"$krb5asrep$23$user@domain.com:{asrep_checksum}${asrep_edata2}:extra", edata2_rule),
            (f"$krb5asrep$17$user@domain.com:{asrep_checksum}${asrep_edata2}", asrep_shape),
            (f"$krb5asrep$23$user$realm${asrep_checksum}", asrep_shape),
        ],
    )

    # --- WPA ---------------------------------------------------------------
    wpa_shape = "expected the shape WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*<anonce>*<eapol>*<message pair>]"
    mic, essid = OFFICIAL["wpa"].split("*")[2], OFFICIAL["wpa"].split("*")[5]
    frame1, frame2 = eapol_frame(1).hex(), eapol_frame(2).hex()
    eapol = wpa_eapol("hashcat!", 1, "00")
    eapol_mic, eapol_anonce = eapol.split("*")[2], eapol.split("*")[6]
    add(
        "wpa",
        [
            (OFFICIAL["wpa"], "hashcat!"),
            (wpa_pmkid(SECOND, False), SECOND),
            (wpa_pmkid(THIRD, True), THIRD),
            (wpa_eapol("hashcat!", 1, "00"), "hashcat!"),
            (wpa_eapol(SECOND, 2, "02"), SECOND),
            (wpa_eapol(THIRD, 2, "03"), THIRD),
        ],
        [
            (OFFICIAL["wpa"][:-1], wpa_shape),
            (pmkid_line(mic, "0"), wpa_shape),
            (pmkid_line(mic, "zz"), wpa_shape),
            (f"WPA*01*{mic}*{MAC_AP.hex()}*{MAC_STA.hex()}*{essid}*{eapol_anonce}*{frame1}*00", wpa_shape),
            (pmkid_line(mic, type="03"), "802.11r Fast BSS Transition records (types 3 and 4) are not supported"),
            (pmkid_line(mic, type="04"), "802.11r Fast BSS Transition records (types 3 and 4) are not supported"),
            (pmkid_line(mic, type="05"), "the type must be 01 or 02"),
            (pmkid_line(mic, type="1"), "the type must be 01 or 02"),
            (pmkid_line(mic[:-2]), "the MIC or PMKID must be 32 hexadecimal characters"),
            ("WPA*01*" + "z" * 32 + f"*{MAC_AP.hex()}*{MAC_STA.hex()}*{essid}***", "the MIC or PMKID must be 32 hexadecimal characters"),
            (pmkid_line(mic, ap=MAC_AP.hex()[:-2]), "the MAC addresses must be 12 hexadecimal characters each"),
            (pmkid_line(mic, station="zz" * 6), "the MAC addresses must be 12 hexadecimal characters each"),
            (pmkid_line(mic, essid=""), "the ESSID must be 1-32 bytes"),
            (pmkid_line(mic, essid="abc"), "the ESSID must be 1-32 bytes"),
            (pmkid_line(mic, essid="41" * 33), "the ESSID must be 1-32 bytes"),
            (pmkid_line(mic, essid="zz"), "the ESSID must be 1-32 bytes"),
            (eapol_line(eapol_mic, eapol_anonce[:-2], frame1), "the ANonce must be 64 hexadecimal characters"),
            (eapol_line(eapol_mic, "z" * 64, frame1), "the ANonce must be 64 hexadecimal characters"),
            (f"WPA*02*{eapol_mic}*{MAC_AP.hex()}*{MAC_STA.hex()}*{essid}*{eapol_anonce}*{frame1}", wpa_shape),
            (eapol_line(eapol_mic, eapol_anonce, frame1[:30]), "the EAPOL frame must be 16-256 bytes"),
            (eapol_line(eapol_mic, eapol_anonce, frame1 + "00" * 141), "the EAPOL frame must be 16-256 bytes"),
            (eapol_line(eapol_mic, eapol_anonce, frame1 + "z"), "the EAPOL frame must be 16-256 bytes"),
            (eapol_line(eapol_mic, eapol_anonce, with_key_version(frame2, 3)), "AES-CMAC (key version 3) EAPOL records are not supported"),
            (eapol_line(eapol_mic, eapol_anonce, with_key_version(frame1, 3)), "AES-CMAC (key version 3) EAPOL records are not supported"),
            (eapol_line(eapol_mic, eapol_anonce, with_key_version(frame2, 0)), "the EAPOL key version must be 1 or 2"),
            (eapol_line(eapol_mic, eapol_anonce, frame1, "0"), wpa_shape),
            (eapol_line(eapol_mic, eapol_anonce, frame1, "zz"), wpa_shape),
        ],
    )

    # --- the two in-package ports ------------------------------------------
    argon2_shape = "expected the shape $argon2id$v=<version>$m=<m>,t=<t>,p=<p>$<salt>$<tag>"
    add(
        "argon2id",
        [
            (argon2id_hash(SECOND, b"saltsalt", memory_kib=32, iterations=2, parallelism=1), SECOND),
            (argon2id_hash(THIRD, b"salt-16-bytes-", memory_kib=256, iterations=3, parallelism=4, version=16), THIRD),
            (argon2id_hash("hashcat!", b"another-salt", memory_kib=64, iterations=1, parallelism=2, data=b"ctx", out_len=16), "hashcat!"),
        ],
        [
            ("$argon2id$v=19$m=65536,t=3", argon2_shape),
            ("", argon2_shape),
            ("$argon2id$v=13$m=32,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", "the version must be 16 or 19"),
            ("$argon2id$v=19$m=32,t=0,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", "the iteration count must be at least 1"),
            ("$argon2id$v=19$m=32,t=1,p=0$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", "the parallelism must be between 1 and 32"),
            ("$argon2id$v=19$m=32,t=1,p=33$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", "the parallelism must be between 1 and 32"),
            ("$argon2id$v=19$m=8,t=1,p=4$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", "the memory must be at least 32 KiB"),
            ("$argon2id$v=19$m=32,t=1,p=1$c2FsdHNhbHQ=$AAAAAAAAAAAAAAAAAAAAAA", "a base64 field is not valid"),
            ("$argon2id$v=19$m=32,t=1,p=1$c2FsdHNh$AAAAAAAAAAAAAAAAAAAAAA", "the salt must be at least 8 bytes"),
            ("$argon2id$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$AAA", "the tag must be 4-64 bytes"),
            ("$argon2id$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$" + "A" * 88, "the tag must be 4-64 bytes"),
            ("$argon2id$v=19$m=1048577,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", "the memory 1048577 KiB is above the 1048576 KiB limit"),
            ("$argon2i$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU", "only the Argon2id variant is supported"),
        ],
        slow={"hash": OFFICIAL["argon2id"], "password": PASSWORD},
    )
    add(
        "yescrypt",
        [
            (yescrypt_hash(SECOND, b"saltsalt", n=256, r=1, p=1), SECOND),
            (yescrypt_hash(THIRD, b"salt-16-bytes-", n=1024, r=8, p=1, t=1), THIRD),
        ],
        [
            ("$y$j9T$oJqQoBLMgF5", "expected the shape $y$<params>$<salt>$<digest>"),
            ("", "expected the shape $y$<params>$<salt>$<digest>"),
            ("$y$!$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD", "invalid parameter string"),
            ("$y$j9T$$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD", "the salt must be 1-64 bytes"),
            ("$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7", "the digest must be 32 bytes"),
            ("$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vx!", "the salt or digest is not valid crypt base64"),
        ],
        slow={"hash": OFFICIAL["yescrypt"], "password": PASSWORD},
    )
    return formats


DETECTOR_FORMATS = (
    "pbkdf2_sha1",
    "pbkdf2_sha256",
    "pbkdf2_sha512",
    "django_sha1",
    "netntlmv1",
    "netntlmv2",
    "joomla",
    "aspnet_identity_v3",
)
PREFIX_FORMATS = tuple(name for _, name in PREFIX_SIGNATURES)

ARGON2_NEIGHBOUR = "Only the Argon2id variant ($argon2id$) is supported."
GOST_NEIGHBOUR = "gost-yescrypt ($gy$) is not supported."
KERBEROS_KIND = "Only Kerberos 5 TGS-REP and AS-REP tickets (etype 23) are supported."

NEIGHBOURS = [
    (
        "$argon2d$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU",
        ARGON2_NEIGHBOUR,
    ),
    (
        "$argon2i$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU",
        ARGON2_NEIGHBOUR,
    ),
    (
        "$argon2$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU",
        ARGON2_NEIGHBOUR,
    ),
    (
        "$gy$j9T$HtyOX9cwJ2Dh8LlJV8IJ30$ZCSJt69pE/HLXFfIuxukRc2PlNla.tbqJxUHCp/WHVD",
        GOST_NEIGHBOUR,
    ),
    (
        "$krb5tgs$18$user$realm$b548e10f5694ae018d7ad63c257af7dc$35e8e45658860bc31a859b41a08989265f4ef8afd",
        "Kerberos etype 18 is not supported; only etype 23 is.",
    ),
    (
        "$krb5asrep$17$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497cb51b6c8116d6407a782ea0e1c",
        "Kerberos etype 17 is not supported; only etype 23 is.",
    ),
    (
        "$krb5pa$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497cb51b6c8116d6407a782ea0e1c",
        KERBEROS_KIND,
    ),
]

HEX_SHAPES = [
    ("299bd128c1101fd6", ["lm"]),
    ("8743b52063cd84097a65d1633f5c74f5", ["md5", "ntlm", "md4", "lm"]),
    ("b89eaac7e61417341b710b727768294d0e6a277b", ["sha1", "ripemd160"]),
    ("e4fa1555ad877bf0ec455483371867200eee89550a93eff2f95a6198", ["sha224", "sha512_224"]),
    ("127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935", ["sha256", "sha512_256", "sha3_256"]),
    ("2" * 96, ["sha384"]),
    ("3" * 128, ["sha512", "sha3_512"]),
]
HEX_ERRORS = [
    (
        "a" * 41,
        "Unsupported hash shape: 41 hexadecimal characters. Supported formats are 16, 32, 40, 56, "
        "64, 96, 128 characters long (LM: 16 or 32, MD5/NTLM/MD4: 32, SHA-1: 40, SHA-224: 56, "
        "SHA-256: 64, SHA-384: 96, SHA-512: 128).",
    ),
    (
        "zz",
        "The hash value contains characters that are not hexadecimal ('z'). "
        "Supported formats use 0-9 and a-f only.",
    ),
    (
        "",
        "The hash value is empty. Provide a hexadecimal digest such as a 32-character "
        "(MD5/NTLM/MD4/LM) or 64-character (SHA-256) value.",
    ),
]
AMBIGUOUS_ERROR = (
    "This hash shape matches more than one supported format (md5, ntlm, md4, lm). "
    "Select an algorithm explicitly (--algorithm md5 or ntlm or md4 or lm) before auditing."
)


def identified(value: str) -> dict:
    """Record what identification makes of ``value``."""
    try:
        assessment = assess_hash(value)
    except HashInputError as exc:
        return {"value": value, "error": str(exc)}
    return {
        "value": value,
        "algorithms": list(assessment.compatible_algorithms),
        "normalized": assessment.normalized,
        "signature": assessment.signature,
    }


def selected(value: str, algorithm: str | None = None) -> dict:
    """Record what selection makes of ``value`` (auto or explicit)."""
    entry: dict = {"value": value}
    if algorithm is not None:
        entry["algorithm"] = algorithm
    try:
        assessment, chosen = select_algorithm(value, algorithm)
    except HashInputError as exc:
        return entry | {"error": str(exc)}
    return entry | {"algorithm": chosen, "hash": assessment.normalized}


def check_python(formats: dict[str, dict], check_slow: bool) -> None:
    """Fail unless the Python implementation agrees with every expectation."""
    for name, block in formats.items():
        for entry in block["examples"]:
            if verify_candidate(entry["password"], name, entry["hash"]) is not True:
                raise SystemExit(f"{name}: example does not verify: {entry['hash'][:48]}")
            for password in block["rejects"]:
                if verify_candidate(password, name, entry["hash"]) is not False:
                    raise SystemExit(f"{name}: {password!r} must not verify: {entry['hash'][:48]}")
        for entry in block["invalid"]:
            try:
                parse_target(name, entry["value"])
            except FormatError as exc:
                if exc.reason != entry["reason"]:
                    raise SystemExit(
                        f"{name}: {entry['value'][:40]!r}: reason {exc.reason!r} != {entry['reason']!r}"
                    ) from None
            else:
                raise SystemExit(f"{name}: accepted an invalid value: {entry['value'][:40]!r}")
        if check_slow and "slow" in block:
            slow = block["slow"]
            if verify_candidate(slow["password"], name, slow["hash"]) is not True:
                raise SystemExit(f"{name}: the published example does not verify")
    for value, expected in NEIGHBOURS + HEX_ERRORS:
        if identified(value).get("error") != expected:
            raise SystemExit(f"identification of {value[:32]!r}: {identified(value)}")
    for value, expected in HEX_SHAPES:
        if identified(value)["algorithms"] != expected:
            raise SystemExit(f"identification of {value[:16]!r}: {identified(value)}")
    for name, stored in LEGACY_ADAPTIVE.items():
        entry = identified(stored)
        if entry.get("algorithms") != [name]:
            raise SystemExit(f"identification of the {name} example: {entry}")


def build_hashlist(formats: dict[str, dict]) -> dict:
    """A mixed hashlist: bare and prefixed digests plus self-contained lines."""
    def example(name: str, password: str) -> str:
        return next(e["hash"] for e in formats[name]["examples"] if e["password"] == password)

    lines = [
        (hashlib.sha384(PASSWORD.encode()).hexdigest(), "sha384", PASSWORD),
        ("md5:" + hashlib.md5(b"password").hexdigest(), "md5", "password"),
        ("pbkdf2_sha1:" + example("pbkdf2_sha1", SECOND), "pbkdf2_sha1", SECOND),
        (LEGACY_ADAPTIVE["bcrypt"], "bcrypt", PASSWORD),
        (LEGACY_ADAPTIVE["sha512crypt"], "sha512crypt", PASSWORD),
        (LEGACY_ADAPTIVE["phpass"], "phpass", PASSWORD),
        (example("yescrypt", SECOND), "yescrypt", SECOND),
        (example("argon2id", THIRD), "argon2id", THIRD),
        (example("wpa", SECOND), "wpa", SECOND),
        (example("krb5tgs", THIRD), "krb5tgs", THIRD),
        (example("krb5asrep", SECOND), "krb5asrep", SECOND),
        (example("netntlmv2", THIRD), "netntlmv2", THIRD),
        (example("netntlmv1", SECOND), "netntlmv1", SECOND),
        (example("joomla", SECOND), "joomla", SECOND),
        (example("aspnet_identity_v3", SECOND), "aspnet_identity_v3", SECOND),
        (example("django_pbkdf2_sha256", SECOND), "django_pbkdf2_sha256", SECOND),
        (example("django_sha1", SECOND), "django_sha1", SECOND),
        (example("drupal7", SECOND), "drupal7", SECOND),
        (example("md5crypt", THIRD), "md5crypt", THIRD),
        (example("sha256crypt", SECOND), "sha256crypt", SECOND),
        (example("scrypt", SECOND), "scrypt", SECOND),
        (example("pbkdf2_sha256", SECOND), "pbkdf2_sha256", SECOND),
        (example("pbkdf2_sha512", THIRD), "pbkdf2_sha512", THIRD),
    ]
    return {
        "wordlist": [PASSWORD, "hashcat!", SECOND, THIRD, "password", "wrong-password"],
        "lines": ["# a mixed hashlist"] + [line for line, _, _ in lines],
        "targets": [
            {"line": index + 2, "algorithm": algorithm, "password": password}
            for index, (_, algorithm, password) in enumerate(lines)
        ],
        "rejected": [
            {
                "line": len(lines) + 2,
                "value": "md5_salt_pass:" + hashlib.md5(b"password").hexdigest() + ":salt",
                "refused_salted": "md5_salt_pass",
            },
            {
                "line": len(lines) + 3,
                "value": HEX_SHAPES[1][0],
                "ambiguous": list(HEX_SHAPES[1][1]),
            },
        ],
    }


def main() -> None:
    check_slow = "--check-slow" in sys.argv[1:]
    formats = build_formats()
    check_python(formats, check_slow)

    identification = [identified(value) for value, _ in NEIGHBOURS]
    identification += [identified(value) for value, _ in HEX_SHAPES]
    identification += [identified(value) for value, _ in HEX_ERRORS]
    identification += [identified(stored) for stored in LEGACY_ADAPTIVE.values()]
    auto_select, explicit = [], []
    for name, block in formats.items():
        for entry in block["examples"]:
            entry_id = identified(entry["hash"])
            if (name in PREFIX_FORMATS or name in DETECTOR_FORMATS) and entry_id.get("algorithms") != [name]:
                raise SystemExit(f"{name}: example not identified as itself: {entry_id}")
            identification.append(entry_id)
            auto_select.append(selected(entry["hash"]))
            explicit.append(selected(entry["hash"], name))
        for entry in block["invalid"]:
            identification.append(identified(entry["value"]))
            explicit_entry = selected(entry["value"], name)
            if explicit_entry.get("error") != entry["message"]:
                raise SystemExit(
                    f"{name}: explicit error {explicit_entry.get('error')!r} != {entry['message']!r}"
                )
            explicit.append(explicit_entry)
    for value, _ in HEX_SHAPES:
        auto_select.append(selected(value))
    probed = selected(HEX_SHAPES[1][0])
    if probed.get("error") != AMBIGUOUS_ERROR:
        raise SystemExit(f"ambiguous auto-selection: {probed}")
    auto_select.append(probed)

    vectors = {
        "version": 1,
        "password": PASSWORD,
        "limits": LIMITS,
        "catalog": {
            "algorithms": [
                {
                    "name": name,
                    "label": ALGORITHM_LABELS[name],
                    "kind": "salted" if is_salted(name) else "adaptive" if is_adaptive(name) else "fast",
                    "family": ALGORITHM_FAMILIES[name],
                    "hashcat_mode": HASHCAT_MODES[name],
                    "syntax": ALGORITHM_SYNTAX[name],
                }
                for name in ALGORITHM_NAMES
            ],
            "families": [{"name": name, "label": label} for name, label in FAMILIES],
        },
        "legacy_adaptive": {
            name: {"hash": value, "password": PASSWORD} for name, value in LEGACY_ADAPTIVE.items()
        },
        "formats": formats,
        "identification": identification,
        "auto_select": auto_select,
        "explicit": explicit,
        "hashlist": build_hashlist(formats),
    }
    for name, block in formats.items():
        if "slow" in block and not check_slow:
            print(f"note: {name}: published example not re-verified (pass --check-slow)")

    target = ROOT / "tests" / "fixtures" / "hash_format_vectors.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {target} ({target.stat().st_size} bytes)")
    print(f"formats={len(formats)} identification={len(identification)} "
          f"auto_select={len(auto_select)} explicit={len(explicit)}")


if __name__ == "__main__":
    main()
