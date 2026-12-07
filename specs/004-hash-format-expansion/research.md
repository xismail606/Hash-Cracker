# Research: Hash Format Expansion (Phase 12)

**Date**: 2026-12-06
**Goal**: resolve every unknown needed to add 20 hash formats to both backends with hashcat-compatible input syntax, signature identification, hashlist support, and no new Python runtime dependency.

Every construction below was checked against primary sources on 2026-12-06 — the hashcat repository on GitHub (`src/modules/module_*.c`, `OpenCL/m*-pure.cl`, `tools/test_modules/*.py`), the hashcat wiki example-hashes page, the Openwall yescrypt reference, and the ASP.NET Core `PasswordHasher` source. Constructions were additionally reproduced in Python against the published example hashes where noted. D14 lists exactly what was and was not reproduced.

## D1. Hashcat mode numbers (authoritative for all documentation)

The operator's list contained three errors. Verified numbers:

| Format | Mode (original, still accepted) | Renumbered to (hashcat 8.x) | Note |
|---|---|---|---|
| SHA3-256 / SHA3-512 | 17400 / 17600 | — | |
| md5crypt / sha256crypt / sha512crypt | 500 / 7400 / 1800 | — | |
| **yescrypt** | **36100** | — | The list said 30600; 30600 is bcrypt(sha256($pass)) |
| PBKDF2-HMAC-SHA1 | 12000 | 40032 | |
| PBKDF2-HMAC-SHA256 | 10900 | 40024 | |
| PBKDF2-HMAC-SHA512 | 12100 | 40034 | |
| Django (PBKDF2-SHA256) | 10000 | 40022 | |
| **Django (SHA-1)** | **124** | — | The list said "PBKDF2-SHA1 12400"; 12400 is BSDi Crypt. Django's hashcat mode is plain `sha1(salt.pass)` |
| Drupal 7 | 7900 | 40020 | |
| Joomla | 11 | — | md5($pass.$salt), `hash:salt` |
| **ASP.NET Identity V3** | **12100 (default PRF)** | 40034 | No native mode; the AQ blob is PBKDF2 and stores its PRF. PRF 2 (default) converts to `sha512:<iterations>:<base64 salt>:<base64 subkey>`; PRF 0/1 convert to `sha1:`/`sha256:` and use modes 12000/10900 |
| scrypt | 8900 | — | |
| Argon2id | 34000 | — | The module also accepts argon2d/argon2i; out of scope here |
| NetNTLMv1 / NetNTLMv2 | 5500 / 5600 | — | 27000/27100 are the NT-hash-input variants, not in scope |
| Kerberos 5 TGS-REP / AS-REP | 13100 / 18200 | — | etype 23 (RC4) only; etypes 17/18 are 19600/19700/19800/19900, not in scope |
| WPA/WPA2 | 22000 | — | WPA-PBKDF2-PMKID+EAPOL |

Module files for the renumbered modes no longer exist under their old numbers (`module_10000.c` is gone; `module_40022.c` is the file). The wiki's rendered table is partially broken (rows after 32501 are swallowed into one cell), so 34000 and 36100 only appear in its raw text. **Decision**: documentation quotes the original number, which current hashcat still accepts.

**Amendment 2026-12-07**: the operator asked for a hashcat mode on ASP.NET Identity V3. There is still no native AQ mode in hashcat 8.1.0, but the blob is PBKDF2 with an explicit PRF, iteration count, salt, and subkey. The default PRF is HMAC-SHA512, so it maps to the generic PBKDF2-HMAC-SHA512 mode (12100; 8.x: 40034) once converted to `sha512:<iterations>:<base64 salt>:<base64 subkey>`; PRF 1 (HMAC-SHA256) and PRF 0 (HMAC-SHA1) convert to `sha256:` / `sha1:` and use modes 10900 / 12000. The SHA-512 conversion was verified against the reported target and its recovered password `P@ssw0rd!`. The catalog now reports 12100 for `aspnet_identity_v3` (the default PRF); `sha512_224` and `sha512_256` still have no equivalent and stay `null`.

## D2. Catalog placement, kinds, and families

**Decision**: the 20 new formats are appended after the existing 23 in registry order; nothing existing moves. SHA3-256/512 are `fast` formats (bare hex digests; hashlist- and benchmark-eligible exactly like SHA-256). The other 18 are `adaptive`-kind (verify-only, the full string is the target, no separate salt), the same machinery the existing bcrypt/sha512crypt/phpass use. No fourth kind is introduced: the API vocabulary stays `fast | salted | adaptive`, which keeps the change additive.

**Rationale**: the existing order is pinned byte-for-byte between the backends (`contracts/api.md` of Phase 11); appending keeps it a prefix. A new kind would add contract surface for no behavior difference — every new verify-only format needs exactly "parse the string, verify a candidate".

**Alternatives considered**: a `structured` kind for the non-KDF formats (rejected: more surface, no behavior difference); modelling Joomla and Django SHA-1 as salted fast formats with an embedded salt (rejected: they would need a separate hashlist data path for a negligible speed gain).

Every format also gets a `family` for the picker and docs, in this display order:

| family | label | formats |
|---|---|---|
| `common` | Common hashes | md5, sha256, sha1, sha224, sha384, sha512, md4, sha512_224, sha512_256, ripemd160, **sha3_256, sha3_512** |
| `salted` | Salted fast hashes | the 8 existing `*_pass_salt`/`*_salt_pass` |
| `password_hashing` | Password hashing (KDF) | bcrypt, **pbkdf2_sha1, pbkdf2_sha256, pbkdf2_sha512, scrypt, argon2id** |
| `windows` | Windows | lm, ntlm, **netntlmv1, netntlmv2, krb5tgs, krb5asrep** |
| `linux` | Linux / Unix | sha512crypt, **md5crypt, sha256crypt, yescrypt** |
| `web` | Web applications | phpass, **django_pbkdf2_sha256, django_sha1, drupal7, joomla, aspnet_identity_v3** |
| `wireless` | Wi-Fi | **wpa** |

Identifiers: `sha3_256, sha3_512, md5crypt, sha256crypt, yescrypt, pbkdf2_sha1, pbkdf2_sha256, pbkdf2_sha512, django_pbkdf2_sha256, django_sha1, drupal7, joomla, aspnet_identity_v3, scrypt, argon2id, netntlmv1, netntlmv2, krb5tgs, krb5asrep, wpa`. The Kerberos names follow the `$krb5tgs$` / `$krb5asrep$` signatures so they are discoverable from the hash itself.

## D3. Identification: signatures, detectors, and neighbour errors

**Decision**: three ordered steps in `assess_hash`, after trimming.

1. **Neighbour errors** — strings that look like a supported family but are a variant the tool does not handle get an explicit message instead of "not hexadecimal" (message texts pinned in `contracts/formats.md`).
2. **Prefix signatures** — a fixed-order table of literal prefixes maps to one format, exactly like today's `$2`/`$6$`/`$P$`. Prefix alone identifies; structure is validated when an audit is submitted (today's behavior for the three adaptive formats, unchanged).
3. **Structure detectors** — for formats whose notation has no distinctive leading literal (PBKDF2 `sha1:…`, Joomla, Django SHA-1, NetNTLMv1/v2, ASP.NET), the strict parser is the detector: a string is that format if and only if it parses. A cheap "looks like" pre-check routes a malformed string to the right parser so the operator gets the real reason rather than a hex error.
4. Bare hex shapes (unchanged rules; two groups grow).

**Rationale**: prefix-only keeps the old formats' behavior untouched; parser-as-detector avoids misclassifying arbitrary `a::b:…` text.

**Verified inputs**: the official example hashes (password `hashcat`) used as vectors, from the module sources: 17400, 17600, 500, 7400, 12000/40032, 10900/40024, 12100/40034, 10000/40022, 124, 7900/40020, 11, 8900, 34000, 36100, 5500, 5600, 13100, 18200, 22000.

## D4. Constructions (per family), with sources

**SHA3-256 / SHA3-512** — bare digests, 64 and 128 hex. They join the ambiguity groups: 64-hex becomes SHA-256 / SHA-512-256 / SHA3-256 and 128-hex becomes SHA-512 / SHA3-512.

**md5crypt (500), sha256crypt (7400)** — crypt(3) strings. Accepted shape from hashcat's module regexes: `$1$` + 1–8 crypt-b64 chars + `$` + 22; `$5$` + optional `rounds=N$` + 0–16 crypt-b64 chars + `$` + 43. Python: passlib `md5_crypt` / `sha256_crypt` (both verified working on this interpreter's passlib 1.7.4). Rust: the `sha-crypt` crate already in the workspace provides `md5_check` and `sha256_check`. Reproduced in Python against the examples.

**PBKDF2-HMAC-SHA1/256/512 (12000/10900/12100)** — `<alg>:<iterations>:<base64 salt>:<base64 digest>`. The salt is **base64-decoded**, not raw ASCII: verified against all three examples (raw-ASCII and hex-decoded variants do not reproduce them; older hashcat releases used a hex salt with `--hex-salt`, the current syntax does not). Digest length is whatever the line decodes to. Both backends: `hashlib.pbkdf2_hmac` / the `pbkdf2` crate.

**Django PBKDF2-SHA256 (10000)** — `pbkdf2_sha256$<iterations>$<salt>$<base64 of 32 bytes>`; the framework's own format (`django.contrib.auth.hashers.PBKDF2PasswordHasher`). Reproduced.

**Django SHA-1 (124)** — `sha1$<salt>$<40 hex>` = `sha1(salt . pass)`, hashcat's `module_00124.c` recipe `sha1(salt . pass)`. Same construction as the existing `sha1_salt_pass` in a different notation; kept as its own format because the operator listed it and the notation is what the framework stores. Reproduced.

**Drupal 7 (7900)** — `$S$` + one itoa64 char giving log2(iterations) + 8-char salt + 43-char hash. `h = sha512(salt . pass); repeat iterations times { h = sha512(h . pass) }` — the initial digest is followed by `iterations` **more** rounds (`module_40020.c` recipe; an off-by-one was caught and fixed while reproducing the example). The 43 stored characters encode the first 32 bytes of the final digest little-endian in itoa64.

**Joomla (11)** — `<32 hex md5>:<salt>` = `md5(pass . salt)`. Reproduced.

**ASP.NET Identity V3** — the framework stores `Convert.ToBase64String` of `{ 0x01, prf (uint32 big-endian), iteration count (uint32 big-endian), salt length (uint32 big-endian), salt, subkey }` (verified in `Microsoft.AspNetCore.Identity.PasswordHasher`, `HashPasswordV3` / `VerifyHashedPasswordV3`). prf 0 = HMAC-SHA1, 1 = HMAC-SHA256, 2 = HMAC-SHA512; salt and subkey must each be at least 16 bytes; verification is PBKDF2(password, salt, prf, iterations, len(subkey)) == subkey. The iteration count is inside the string, so no extra operator input is needed. A base64 string that starts with `AQ` is the marker byte `0x01` followed by a zero PRF byte, which is what makes the format recognizable on sight.

**scrypt (8900)** — `SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>`; N a power of two ≥ 2. Python `hashlib.scrypt` is C (OpenSSL) and verified against the example; its default 32 MiB `maxmem` must be raised for larger parameters. Rust: the `scrypt` crate already in the workspace.

**Argon2id (34000)** — PHC string `$argon2id$v=19$m=…,t=…,p=…$<b64 salt>$<b64 tag>` (RFC 9106; version 16 or 19 accepted, as hashcat does). No Python library is added (operator decision): an in-package pure-Python implementation (`argon2.py`) covers it; Rust uses the RustCrypto `argon2` crate. The optional `argon2-cffi` accelerator is deferred.

**yescrypt (36100)** — `$y$<params>$<crypt-b64 salt>$<43-char digest>` as produced by libxcrypt. Rust: the RustCrypto `yescrypt` crate (repository `RustCrypto/password-hashes`). Python: the PyPI package `yescrypt` 1.0.1 (published 2026-11-18) carries **no license at all**, so it can be neither depended on nor vendored; instead the BSD-2-Clause reference (Openwall `yescrypt`, `yescrypt-ref.c` + `yescrypt-common.c`) is ported into `yescrypt.py` with its copyright notice retained. The parameter decoding (including the flavour-specific 32-bit byte swap in the base64 codec) and every flag set that needs no ROM are ported; test vectors are the reference's 25 `TESTS-OK` KAT lines plus the official hashcat example.

**NetNTLMv2 (5600)** — `user::domain:<16-hex server challenge>:<32-hex digest>:<hex blob>`. `key = HMAC-MD5(NT hash, UTF-16LE(ASCII-upper(user) + domain))`; `digest = HMAC-MD5(key, server challenge || blob)`. The username is upper-cased ASCII-only (`bytes.upper()`), matching hashcat's `toupper()` per byte. Reproduced against the example.

**NetNTLMv1 (5500)** — `user::domain:<A>:<48-hex response>:<C 16 hex>`. The effective challenge is decided exactly as `module_05500.c` does: if A is 48 hex characters and its bytes 8–23 are zero (the ESS layout `8-byte client challenge + 16 zero bytes`; the module's test reads zero words 2–5 of the 24-byte value), the challenge is `MD5(C || A[:8])[:8]`; otherwise it is C itself (the classic non-ESS layout). The response is `DES(k1, ch) || DES(k2, ch) || DES(k3, ch)` with the NT hash zero-padded to 21 bytes as three DES keys, each fed as its raw seven bytes (Passlib's `des_encrypt_block` expands it; handing it an eight-byte key gives a wrong result on Python 3). Reproduced against the example during implementation. Username and domain are not used in the computation.

**Kerberos 5 etype 23 — TGS-REP (13100) and AS-REP (18200)** — `k1 = HMAC-MD5(NT hash, usage)` with usage `02 00 00 00` (TGS-REP) or `08 00 00 00` (AS-REP) as four little-endian bytes; `k3 = HMAC-MD5(k1, checksum)`; `plaintext = RC4(k3, edata2)`; **accepted iff `HMAC-MD5(k1, plaintext) == checksum`** over the whole plaintext. This is the current hashcat kernel (`m13100_a0-pure.cl` `decrypt_and_check`, `m18200_a0-pure.cl`): the kernel decrypts and re-computes the checksum, using the ASN.1 markers only as an early reject. Recomputing the checksum is the stronger test (false accept ≈ 2^-128) and needs no ASN.1 table. An earlier quick check failed because it used the PBKDF2 path of the AES etypes from memory; the kernel is the authority. Accepted input layouts mirror the module: TGS-REP `$krb5tgs$23$*user$realm$spn*$checksum$edata2`, `$krb5tgs$23$user$realm$checksum$edata2`, `$krb5tgs$23$checksum$edata2`, and the John-the-Ripper form `$krb5tgs$spn:checksum$edata2`; AS-REP `$krb5asrep$23$user@realm:checksum$edata2`, `$krb5asrep$user@realm:checksum$edata2`, and `$krb5asrep$23$user$realm$checksum$edata2`. checksum is exactly 32 hex characters; edata2 is at least 64 hex characters. `user`, `realm`, and `spn` are metadata only for etype 23.

**WPA/WPA2 (22000)** — `PMK = PBKDF2-HMAC-SHA1(passphrase, ESSID, 4096, 32)`.
- Type 1 (PMKID): `HMAC-SHA1(PMK, "PMK Name" || MAC_AP || MAC_STA)[:16]`; when bit 0x02 of the message-pair byte is set (AKM 6, PSK-SHA256) the MAC is HMAC-SHA256. Reproduced against the official example (whose passphrase is `hashcat!`, not `hashcat`).
- Type 2 (EAPOL): `PTK = HMAC-SHA1(PMK, "Pairwise key expansion\0" || min(MACs) || max(MACs) || min(nonces) || max(nonces) || "\0")[:16]`; the MIC is HMAC-MD5 (key version 1) or HMAC-SHA1 (key version 2) over the frame with its 16-byte MIC field zeroed. The frame's own nonce is `eapol[17:49]`. Because the expansion sorts both nonces, it does not matter which nonce belongs to the AP, not even for M3 frames (message pairs 3 and 4, which carry the ANonce in the frame and the SNonce in the line — a distinction that only the FT key hierarchy needs).
- Out of scope and refused explicitly: 802.11r Fast BBS Transition records (types 3 and 4) and key version 3 (AES-CMAC). Key version 0 is refused as well, as hashcat's module does. Passphrases outside 8–63 bytes never match.

## D5. Rust crates (all on the workspace's digest 0.11 wave — no version conflicts)

| crate | version | depends on | used for |
|---|---|---|---|
| `sha3` | 0.12 | digest ^0.11 | SHA3-256/512 |
| `pbkdf2` | 0.13 | digest ^0.11, hmac ^0.13, sha1/sha2 ^0.11 | PBKDF2, Django, ASP.NET |
| `argon2` | 0.6 | blake2 ^0.11, password-hash ^0.6 (optional) | Argon2id |
| `yescrypt` | 0.1.0 | hmac ^0.13, sha2 ^0.11 | yescrypt |
| `rc4` | 0.2 | cipher ^0.5 | Kerberos RC4 |

Already present: `scrypt` 0.12, `sha-crypt` 0.5 (also provides `md5_crypt`/`sha256_crypt`), `des` 0.9, `hmac` 0.13, `md-5` 0.11, `sha1`/`sha2` 0.11, `base64` 0.22, `digest` 0.11.

## D6. Python dependencies

**Decision**: no new runtime dependency. passlib 1.7.4 imports and works on the project's Python 3.13.15 for every handler this round needs (`md5_crypt`, `sha256_crypt`, plus the DES block primitive in `passlib.crypto.des`). `hashlib` provides `sha3_256/512`, `pbkdf2_hmac`, and `scrypt`. RC4 is ~15 lines in-crate. `MD4` keeps using the package's existing fallback. Argon2id and yescrypt are in-package implementations.

**Alternatives considered**: `argon2-cffi` (deferred by the operator); the PyPI `yescrypt` package (no license); the `crypt` module (removed in Python 3.13).

## D7. Resource allowances (both backends, same numbers)

- Key-derivation working memory must be ≤ **1 GiB** (1073741824 bytes): scrypt `128·N·r·p`, yescrypt `128·N·r` (times p where the reference says so), Argon2id `1024·m`. Larger parameters are refused with a message giving both numbers.
- Iteration counts must be ≥ 1 and ≤ **10,000,000** (PBKDF2, Django, ASP.NET). Anything bigger would stall a worker for minutes per candidate.
- Strings: Kerberos `edata2` ≤ 16384 hex characters; NetNTLMv2 blob 2–2048 hex characters (even); WPA EAPOL frame 16–256 bytes; ESSID ≤ 32 bytes; base64 payloads must be canonical (correct padding).

## D8. Hashlist resolution and engine path

**Decision**: each hashlist line resolves by one ordered rule (signature → structure detector → explicit `name:` prefix → unambiguous bare hex), and hashlist mode accepts every adaptive-kind format: the 18 new ones **and the existing bcrypt, sha512crypt, phpass**.

**Rationale**: one rule is easier to explain than "adaptive formats are refused except the new ones", and a list of bcrypt hashes is the most common multi-target audit there is. The operator approved hashlists for self-contained formats; bcrypt is one.

**Engine path**: the hashlist worker already computes one digest per fast algorithm and probes targets through dictionaries. Verify-only targets cannot share a digest — each carries its own salt — so the worker additionally calls the format's verify for every unmatched verify-only target. Parsed parameters are cached per process by target string so nothing is re-parsed per candidate. Attempt accounting, early exit when all targets match, pause/resume (matched targets are skipped on resume), and budget semantics are untouched.

**Alternatives considered**: a separate engine loop for verify-only targets (rejected: duplicates pause/cancel/budget logic); refusing adaptive formats in hashlists as today (rejected by the operator).

## D9. API additions (additive)

`GET /api/formats`: each `algorithms` entry gains `family`, `hashcat_mode` (integer or `null`), and `syntax`; a new top-level `families` array lists the seven families in display order. `labels` grows to 43 entries. `POST /api/identify` gains the signature/detector results and the neighbour errors. `POST /api/audits` accepts the 43 identifiers and the new hashlist rules. Nothing is removed or renamed, so the previous release's entries are unchanged. Pinned in `contracts/api.md`.

## D10. Dashboard

The dashboard already renders labels from `/api/formats`; the picker is the only component that hard-codes a category (today's "Salted format (advanced)" select). **Decision**: generalize that select into an advanced picker with `<optgroup>`s built from the `families` array, show the selected format's `syntax` hint, and keep everything else as is. No format name is duplicated in the frontend.

## D11. CLI

`--algorithm` choices come from the registry (43 identifiers). `benchmark` keeps listing non-adaptive formats, so SHA3 joins it automatically. `identify` today prints "Hash shape: N hexadecimal characters" with N = the whole string length for adaptive strings — a known wording quirk mirrored by both CLIs; this round fixes it for every signature-identified format in both CLIs at once ("Signature: <label> (full stored hash string)") since the same code path is being extended.

## D12. Testing strategy

- One shared vector file, `tests/fixtures/hash_format_vectors.json`, read by pytest **and** compiled into the Rust tests with `include_str!`, so both backends are proven against identical inputs: per format the example strings, the passwords that verify, passwords that must fail, and invalid strings with the exact expected message.
- Official hashcat examples (password `hashcat`) are the primary vectors; extra vectors with small cost parameters are generated in-repo so the suite stays fast.
- The two expensive pure-Python vectors (Argon2id m=64 MiB and yescrypt N=4096) run only when `HASHCRACK_SLOW_VECTORS=1`; CI sets it.
- `tests/test_rust_parity.py` gains the new formats (identification, validation messages, verdicts).

## D13. Version and docs

Additive change: **3.1.0 → 3.2.0** on all surfaces (pyproject, package `__init__`, frontend package.json, Rust workspace). README format table and usage guide, CHANGELOG, and the dashboard release-notes data (`frontend/src/data/changelog.js`) get a Phase 12 entry. README quotes the mode numbers from D1.

## D14. What was reproduced, and how

Reproduced in Python against the published example during research: PBKDF2 ×3, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla, md5crypt, sha256crypt, scrypt, NetNTLMv2, WPA PMKID, SHA3-256, SHA3-512. Reproduced against the example during implementation (the module `structured.py`): NetNTLMv1+ESS, Kerberos TGS-REP, Kerberos AS-REP, WPA EAPOL (key versions 1 and 2, self-made frames). Not runnable before an implementation exists: Argon2id, yescrypt, ASP.NET Identity V3 (layout taken from the framework source). All 20 are covered by the shared vectors once implemented; any vector that fails is reported, not skipped.

**The wiki's AS-REP example (mode 18200) is truncated.** Its `edata2` is 226 bytes, but the ticket's own ASN.1 header (`79 81 df`) and the published cleartext ticket in `tools/test_modules/m18200.py` both call for 234 bytes (8-byte confounder + 226); the last 7 bytes are missing, so no implementation can verify it — decrypting it with `hashcat` yields the first 218 ticket bytes and then stops. The shared vector file therefore carries the **completed** line: the same checksum and user, with the 226-byte ticket from the test module re-encrypted under the same RC4 stream. The re-encrypted first 226 bytes equal the wiki's string byte for byte, which proves the reconstruction, and the recomputed checksum `3e156ada591263b8aab0965f5aebd837` equals the stored one. Every other wiki example verifies as published (WPA with the passphrase `hashcat!`).
